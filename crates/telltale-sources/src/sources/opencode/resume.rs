//! OpenCode's resume adapter: the store's cursor streams, the read stored
//! positions resume, how a position is written in a resume token, and what
//! each progress variant means for them.
//!
//! Every read of an OpenCode v2 store advances the `session_part` stream: the
//! newest `time_updated` of a message and its parts, so a part updated after its
//! message moves the message ahead of the position and is read again. The name
//! says who wrote the position, a reader that knows parts, and not whether the
//! store has any. A position therefore stays valid when the `session_part`
//! table appears or disappears. OpenCode creates the table empty, and moving a
//! message's content into it refreshes the message's own `time_updated`
//! (v2.6.6 `packages/core/src/session/projector.ts`, `prepareAssistantParts`),
//! so nothing behind a position gains content that was not read.
//!
//! `session_message` is the stream of releases that did not know the table.
//! They read messages with parts as empty and moved past them, so their
//! position does not prove that parts were read, and no read advances it any
//! more. Resuming one in a store with parts starts at the earliest message, and
//! below the position's overlap selects only messages that have parts; the
//! rest was read then and is not repeated. The position's checkpoint carries
//! over, so the `session_part` position that follows, cut or complete, keeps
//! both rules without further state.
//!
//! The `part` stream belonged to the retired legacy `message`/`part` store:
//! its stored positions and tokens still decode, so existing state stays
//! readable, but they resume nothing, and no read advances them.

use telltale_schema::clients::{NativeSource, SourceKind};

use crate::acquisition::{
    AcquisitionProgress, OPENCODE_SQLITE_RESUME_OVERLAP_MS, OpenCodeSqliteReadOptions,
    ResumeDescriptor, ResumePosition, SourceRead,
};

/// Retired legacy `message`/`part` store: a part `time_updated` high-water.
const PART: &str = "part";
/// OpenCode v2 store as read by releases that did not know `session_part`.
const SESSION_MESSAGE: &str = "session_message";
/// OpenCode v2 store read with its parts, if it has any.
const SESSION_PART: &str = "session_part";

pub(crate) const DESCRIPTOR: ResumeDescriptor = ResumeDescriptor::new(
    NativeSource::OPENCODE_SQLITE,
    SourceKind::Sqlite,
    &[PART, SESSION_MESSAGE, SESSION_PART],
    &[SESSION_MESSAGE, SESSION_PART],
    bootstrap,
    history,
    resume,
    encode,
    decode,
);

/// Token position words. A legacy part position is a bare checkpoint. Readers
/// that do not know `session_part` reject its words.
const SESSION_PART_COORDINATE: &str = "session_part:";
const SESSION_PART_WINDOW_COORDINATE: &str = "session_part_window:";
/// The whole position of [`ResumePosition::earliest`]. No checkpoint can say it: messages
/// can be dated 0, and a position there still has its regression check.
const SESSION_PART_EARLIEST: &str = "session_part_earliest";
const SESSION_MESSAGE_COORDINATE: &str = "session_message:";
/// Older cut tokens lack the raw cut; replay their overlap on upgrade.
const SESSION_MESSAGE_DRAIN_COORDINATE: &str = "session_message_drain:";
/// Cut tokens carry both the monotone checkpoint and the raw continuation.
/// Older readers reject this coordinate rather than skip unfinished overlap.
const SESSION_MESSAGE_WINDOW_COORDINATE: &str = "session_message_window:";

fn bootstrap() -> SourceRead {
    SourceRead::new(OpenCodeSqliteReadOptions::default())
}

fn history() -> SourceRead {
    SourceRead::new(OpenCodeSqliteReadOptions::default().session_message_history())
}

/// A stored position resumes with the shared overlap, incremental limit and
/// regression check. A cut window continues strictly after its raw cut; an
/// older drain without one replays the overlap. A retired `part` position is
/// ignored.
///
/// With positions of both v2 streams, only the `session_part` one says what was
/// read. The other is from an older release that ran again since: it did not
/// know this one, so it bootstrapped and skipped what lies before its newest
/// messages, and its checkpoint only shows how far the store had grown. A
/// caller that starts the first `session_part` position from the checkpoint it
/// takes over ([`ResumeDescriptor::superseded_by`]) is not given messages twice
/// during the catch-up; one that does not is, and misses none either.
fn resume(positions: &[ResumePosition]) -> SourceRead {
    let find = |stream| {
        positions
            .iter()
            .find(|position| position.stream == stream)
            .copied()
    };
    let (messages, parts) = (find(SESSION_MESSAGE), find(SESSION_PART));
    let Some(position) = parts.or(messages) else {
        return bootstrap();
    };
    if position == ResumePosition::earliest(SESSION_PART) {
        return history();
    }
    let newest = messages.map_or(position.checkpoint, |messages| {
        position.checkpoint.max(messages.checkpoint)
    });
    let mut options =
        OpenCodeSqliteReadOptions::default().resume_session_messages_after(position.checkpoint);
    if let Some(cut) = position.continue_after {
        options = options.continue_session_messages_after(cut);
    }
    options.message_resume_high_water = Some(newest);
    SourceRead {
        options,
        parts_only_below: Some(
            position
                .checkpoint
                .saturating_sub(OPENCODE_SQLITE_RESUME_OVERLAP_MS),
        ),
        finds_unread_parts: parts.is_none(),
        continues: false,
        looks_back: parts.is_some(),
        ahead: false,
    }
}

fn encode(position: ResumePosition) -> String {
    if position == ResumePosition::earliest(SESSION_PART) {
        return SESSION_PART_EARLIEST.to_owned();
    }
    let checkpoint = position.checkpoint;
    match (position.stream, position.continue_after) {
        (SESSION_PART, Some(cut)) => format!("{SESSION_PART_WINDOW_COORDINATE}{checkpoint}:{cut}"),
        (SESSION_PART, None) => format!("{SESSION_PART_COORDINATE}{checkpoint}"),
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
    if text == SESSION_PART_EARLIEST {
        return Some(ResumePosition::earliest(SESSION_PART));
    }
    let canonical = |text: &str| {
        text.parse::<i64>()
            .ok()
            .filter(|value| text == value.to_string())
    };
    // The word, its stream, and whether a raw cut follows the checkpoint;
    // `None` is an older drain, which has none.
    let words = [
        (SESSION_PART_WINDOW_COORDINATE, SESSION_PART, Some(true)),
        (SESSION_PART_COORDINATE, SESSION_PART, Some(false)),
        (
            SESSION_MESSAGE_WINDOW_COORDINATE,
            SESSION_MESSAGE,
            Some(true),
        ),
        (SESSION_MESSAGE_DRAIN_COORDINATE, SESSION_MESSAGE, None),
        (SESSION_MESSAGE_COORDINATE, SESSION_MESSAGE, Some(false)),
        ("", PART, Some(false)),
    ];
    let (rest, stream, cut) = words
        .into_iter()
        .find_map(|(word, stream, cut)| Some((text.strip_prefix(word)?, stream, cut)))?;
    let (checkpoint, continue_after) = match cut {
        Some(true) => {
            let (checkpoint, cut) = rest.split_once(':')?;
            (checkpoint, Some(canonical(cut)?))
        }
        _ => (rest, None),
    };
    let checkpoint = canonical(checkpoint).filter(|value| *value >= 0)?;
    if continue_after.is_some_and(|cut| cut > checkpoint) {
        return None;
    }
    Some(ResumePosition {
        stream,
        checkpoint,
        draining: cut != Some(false),
        continue_after,
    })
}

/// What OpenCode progress means to a caller that schedules reads.
impl AcquisitionProgress {
    /// The cursor stream of this coordinate space; `None` for a source without
    /// resumable progress. Store a position under this name.
    pub fn stream(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::OpenCodeSqlite { .. } => Some(PART),
            Self::OpenCodeSessionMessages { .. } => Some(SESSION_PART),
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
    /// Whether it goes on from what was read before.
    #[cfg(feature = "opencode-sqlite")]
    pub(crate) fn looks_back(self) -> bool {
        self.looks_back
    }

    /// Whether it goes on from a position ahead of the clock without going back, so that
    /// messages written since can be missed.
    pub fn is_ahead(self) -> bool {
        self.ahead
    }

    /// Retained-semantics budget of one window; `None` uses the source-wide
    /// budget.
    pub fn window_bytes(self) -> Option<usize> {
        self.options.message_window_bytes
    }

    pub fn with_window_bytes(mut self, bytes: Option<usize>) -> Self {
        self.options.message_window_bytes = bytes;
        self
    }

    /// Continue strictly after a cut window's raw high-water, keeping any
    /// higher checkpoint as the regression floor.
    pub fn continue_after(self, cut: i64) -> Self {
        Self {
            options: self.options.continue_session_messages_after(cut),
            // The first window already started at the earliest message.
            finds_unread_parts: false,
            continues: true,
            looks_back: true,
            ..self
        }
    }

    /// Start at `latest`, inclusive, unless the read starts earlier. From there on it
    /// selects messages without parts too, and before that no more of them than it did.
    pub(crate) fn starting_by(mut self, latest: i64) -> Self {
        let earlier = |from: i64| from.min(latest);
        let options = &mut self.options;
        options.message_min_time_updated = options.message_min_time_updated.map(earlier);
        self.parts_only_below = self.parts_only_below.map(earlier);
        self
    }

    /// Whether it selects every message that `other` would select of the same store. One
    /// without a start selects the newest messages only.
    #[doc(hidden)]
    pub fn covers(self, other: Self) -> bool {
        let (own, others) = (self.options, other.options);
        let starts = (
            own.message_min_time_updated,
            others.message_min_time_updated,
        );
        let starts_as_early = match starts {
            (Some(own), Some(other)) => own <= other,
            (own, other) => own.is_none() && other.is_none(),
        };
        let selects_as_many = self.parts_only_below.is_none_or(|own| {
            let other = other.parts_only_below;
            other.is_some_and(|other| own <= other)
        });
        starts_as_early
            && selects_as_many
            && own.message_limit >= others.message_limit
            && (self.finds_unread_parts || !other.finds_unread_parts)
    }

    /// Re-read the window from `from`, inclusive.
    pub fn reread_from(mut self, from: i64) -> Self {
        self.options.message_min_time_updated = Some(from);
        self
    }
}

#[cfg(test)]
mod tests;
