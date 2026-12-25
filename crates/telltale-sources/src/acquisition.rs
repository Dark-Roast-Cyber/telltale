//! Authoritative Canonical Observation v2 acquisition from local sources.
//!
//! Source modules own canonical semantics. Progress is operational metadata, not
//! canonical evidence or persisted scanner state. Production runtime cutover is
//! separate from this API; acquisition performs no detection or event delivery.
//!
//! File reads come in three modes: `acquire_source` opens the path by name,
//! `acquire_resolved_source` walks an already-canonical path without following a
//! link (the shared scan runtime), and `acquire_source_bounded` opens under a
//! discovery root's trust anchors for investigation.

pub use crate::source_read::BoundedReadError;
use crate::source_read::SourceReadError;
use std::fmt;

use telltale_schema::clients::{ClientId, NativeSource, SourceKind};
use telltale_schema::observation::{
    BoundDimension, BoundedTarget, CanonicalBoundContext, CanonicalObservationV2, CorrelationId,
    ObservedAt, SourceScale,
};

use crate::tool_operation::{BoundedRecord, bounded_records};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;
#[cfg(feature = "opencode-sqlite")]
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::sources::claude::canonical::{ClaudeCanonicalOptions, project_claude_native_records};
use crate::sources::claude::native::ClaudeReader;
use crate::sources::codex::canonical::{CodexCanonicalOptions, project_codex_native_records};
use crate::sources::codex::native::CodexReader;
use crate::sources::copilot::{SESSION_EVENTS_ID, session_events};
use crate::sources::envelope::canonical::{EnvelopeCanonicalOptions, project_envelope_records};
use crate::sources::envelope::native::EnvelopeReader;
#[cfg(feature = "opencode-sqlite")]
use crate::sources::opencode::native::extract_opencode_native_source;
#[cfg(feature = "opencode-sqlite")]
use crate::sources::opencode::session_message::TIMESTAMP_CAPACITY_EXCEEDED;
#[cfg(feature = "opencode-sqlite")]
use crate::sources::opencode::session_message_canonical::{
    SessionMessageProjector, left_out_kinds,
};
use crate::sources::pi::canonical::{PiCanonicalOptions, project_pi_native_records};
use crate::sources::pi::native::PiReader;

#[cfg(test)]
use crate::sources::envelope::native::extract_envelope_records;

mod accounting;
pub(crate) mod containment;
mod contributions;
mod records;
pub(crate) mod transcript;
mod unread;
pub(crate) use accounting::AccountingBuilder;
use accounting::{AMBIGUOUS_SESSION_IDENTITY, ambiguous_sessions};
pub use accounting::{
    AccountingCoverage, AttestedValue, MAX_ATTESTED_SESSIONS, NativeCounts, RecordCounts,
    SessionAccounting, SessionMetadata, SourceAccounting, ToolTableCounts, ToolUsage,
};
pub(crate) use containment::{
    Containment, SessionClaim, first_stated_text, stated_session, stated_text,
};
use containment::{
    INVALID_TOOL_INPUT, INVALID_TOOL_REQUEST, MISSING_SESSION_ID, UNREADABLE_RECORD,
    UNUSABLE_CONTENT,
};
pub use contributions::{ActivityContributions, MAX_CONTRIBUTION_KEYS};
pub(crate) use records::RecordReader;
#[cfg(test)]
pub(crate) use records::read_native_records;
use records::{AcquiredRecords, acquire_jsonl_records, acquire_native_records};
pub use transcript::{
    InjectedText, MAX_TRANSCRIPT_SOURCE_BYTES, TranscriptBatch, TranscriptEntry,
    TranscriptOrderBudget, TranscriptPositions, TranscriptReadOptions, acquire_transcript,
    message_text as transcript_message_text,
};
#[doc(hidden)]
pub use unread::stored_records;

pub struct AcquisitionBatch {
    pub observations: Vec<CanonicalObservationV2>,
    pub progress: AcquisitionProgress,
    pub accounting: SourceAccounting,
    /// Activity facts (tool names, path classes, hosts, call times) left out
    /// of `accounting` because they could not be read or had no room. The
    /// records they come from are evaluated; any such fact makes the
    /// accounting partial.
    pub skipped_contributions: u64,
    /// Native units wholly or partly excluded by the adapter. Progress still
    /// covers these units.
    pub quarantined: Vec<QuarantinedUnit>,
    /// Native units mapped with over-bound tool values replaced, one entry per
    /// replaced field and bound. They are evaluated without those values and
    /// take no part in contribution accounting.
    pub bounded: Vec<BoundedUnit>,
    /// For a cut OpenCode v2 window: the lowest `time_updated` a next window
    /// may re-read so that it repeats at most half of this window's retained
    /// bytes. Re-reading from there lets a next window extend back past this
    /// window's high-water and still make progress.
    pub message_overlap_from: Option<i64>,
    /// How far this source's bounds scale with the bytes read: a JSONL session
    /// source's whole read, otherwise the floor.
    pub source_scale: SourceScale,
    /// Where each observation stands in its session's transcript, when
    /// [`AcquisitionOptions::with_transcript_positions`] asked for it.
    #[doc(hidden)]
    pub transcript_positions: TranscriptPositions,
    /// When each row was written, by `source_sequence`, for a source that is not
    /// read in that order; `None` for a row that does not tell.
    pub row_times: Option<Vec<Option<i64>>>,
    /// What the sessions past [`MAX_ATTESTED_SESSIONS`] say of themselves.
    /// `accounting` does not hold them.
    pub more_sessions: Vec<(CorrelationId, SessionMetadata)>,
}

/// Why a native unit was quarantined and where it is. Carries coordinates
/// only, never source content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinedUnit {
    /// The unit's session ID, when known.
    pub session_id: Option<String>,
    /// The unit's native ID, empty when it has none.
    pub native_id: String,
    /// The unit's position in the source, or how many units it stands for (see
    /// [`Self::stands_for`]). In a Codex rollout that numbers its records it is
    /// the record's number. One without a usable number has the number it should
    /// have, plus 2^52.
    pub source_sequence: u64,
    /// `unbounded_value` (a canonical value bound),
    /// `invalid_tool_input` (an OpenCode tool input of a type its status does
    /// not allow), `invalid_native_contribution` (a hook journal's call with a
    /// tool name, path or URL host the activity counts cannot hold),
    /// `oversized_native_cell` (a stored payload, or a compressed payload's
    /// declared or decoded size, over the read cell limit, never read),
    /// `invalid_compressed_cell` (a compressed payload that is corrupt,
    /// truncated or fails its checksum, never read), `compressed_native_cell`
    /// (a stored payload in a compression this build does not decode, never
    /// read) or
    /// `evaluation_capacity_exceeded` (rows whose smallest window still
    /// exceeded evaluation work or projection capacity, and units that not
    /// every rule read because the source ran out of evaluation work) or
    /// `ambiguous_session_identity` (the unit's session ID equals another one
    /// of the source once normalized, and is not the one stored in that form).
    ///
    /// A unit with a value its harness never writes is evaluated without that
    /// value, and listed once under the first of `unusable_session_id` (its
    /// session is reported as a hash of the stated value), `unusable_call_id`
    /// (the call and its result are not linked), `unusable_tool_name`,
    /// `colliding_names` (names in its arguments or result that are one once
    /// Unicode-normalized; the values are listed under that name),
    /// `unusable_record_id`, `unusable_sequence` (its position),
    /// `unusable_session_metadata` (an agent, model or provider) and
    /// `unusable_content` (a content part, text or state that cannot be read).
    /// `missing_records` says that the source numbers its records and lacks some
    /// before this one, or at its end. It is listed beside what is wrong with the
    /// record itself.
    /// `missing_session_id` (the unit states no session, nor does the source) and
    /// `unreadable_record` (it is no JSON object, or of a shape its harness
    /// does not write) exclude it. `invalid_tool_request` (a call without a
    /// name and arguments) excludes that call. Of a unit listed as
    /// `unbounded_value` or for an unknown content part, the calls, results and
    /// text that map by themselves are evaluated.
    ///
    /// An OpenCode message is listed once per code for the entries that were
    /// left out of it, and its other entries are evaluated: with one of the
    /// value codes above, or, when it has part rows,
    /// `unknown_content_variant`, `invalid_native_part`,
    /// `oversized_native_cell`, `conflicting_session_ownership`,
    /// `misplaced_native_part` (text stored for a message that is not from the
    /// assistant) or a mapping code.
    /// `invalid_assistant_content` marks inline content of a wrong type beside
    /// parts. `tool_calls_not_found` marks a message that ended to run tools
    /// and holds no tool call. `orphaned_native_part` names a message that the
    /// store has parts of and does not hold; it has no position. When there are
    /// more than are named, `orphaned_native_parts_not_named` has no ID and
    /// says how many in [`Self::source_sequence`].
    /// `older_messages_not_sampled` names the newest message left out of a
    /// bootstrap that ended before its message limit, with how many of that
    /// limit it left out in [`Self::source_sequence`].
    /// `session_capacity_exceeded` marks a message of a session past
    /// [`MAX_ATTESTED_SESSIONS`] in one timestamp, which was not evaluated.
    /// `timestamp_capacity_exceeded` marks a message past the row or byte
    /// bounds of one timestamp, which was not evaluated either. When there are
    /// more than are named, `timestamp_messages_not_named` has the timestamp as
    /// its ID and says how many in [`Self::source_sequence`].
    ///
    /// A damaged row of an OpenCode store is `invalid_native_row`, or
    /// `untimed_native_row` when it has no valid time and so no place in the
    /// read order; the ones stored last are evaluated. Its ID is made of its place and a hash of its columns' types
    /// and sizes, and stays the same until the row changes. When there are more
    /// than are named, `untimed_native_rows_not_named` has no ID and says how
    /// many in [`Self::source_sequence`]. A row whose `type` and `data` are
    /// readable is evaluated, and marked with the first of the codes above. One
    /// that states no session has one of its own.
    pub code: &'static str,
    /// The canonical field category and dimension, when the bound reports one.
    pub bound: Option<CanonicalBoundContext>,
}

/// The newest message that a bootstrap sample ends before, because the ones
/// after it fill it.
pub(crate) const NOT_SAMPLED: &str = "older_messages_not_sampled";
/// Further messages like the named ones of a timestamp or without a row.
pub(crate) const TIMESTAMP_NOT_NAMED: &str = "timestamp_messages_not_named";
/// A part of a message that the store does not hold.
pub(crate) const ORPHANED_PART: &str = "orphaned_native_part";
pub(crate) const ORPHANS_NOT_NAMED: &str = "orphaned_native_parts_not_named";
pub(crate) const UNTIMED_NOT_NAMED: &str = "untimed_native_rows_not_named";

/// What an OpenCode store holds in a form its harness does not write: a row,
/// a row that has no place in the read order, and a row's position. The codes
/// that every client shares are in [`containment`].
pub(crate) const INVALID_NATIVE_ROW: &str = "invalid_native_row";
pub(crate) const UNTIMED_NATIVE_ROW: &str = "untimed_native_row";
pub(crate) const UNUSABLE_SEQUENCE: &str = "unusable_sequence";

impl QuarantinedUnit {
    /// How many units this one stands for, when it reports more than itself:
    /// its [`Self::source_sequence`] then, which is no position.
    pub fn stands_for(&self) -> Option<u64> {
        matches!(
            self.code,
            NOT_SAMPLED | TIMESTAMP_NOT_NAMED | ORPHANS_NOT_NAMED | UNTIMED_NOT_NAMED
        )
        .then_some(self.source_sequence)
    }

    /// Whether the source holds a value there that its harness does not write.
    /// Such a source was not read as it is, so a scan counts it as a failure,
    /// although the rest of it is evaluated.
    pub fn is_damage(&self) -> bool {
        containment::is_damage(self.code)
    }

    /// Whether damage ([`Self::is_damage`]) left some of what the unit says
    /// unread, or all of it, and not only an id or the like.
    pub fn is_unread(&self) -> bool {
        matches!(
            self.code,
            INVALID_NATIVE_ROW
                | MISSING_SESSION_ID
                | INVALID_TOOL_REQUEST
                | INVALID_TOOL_INPUT
                | UNREADABLE_RECORD
                | UNUSABLE_CONTENT
        )
    }
}

/// Where a native unit with replaced tool values is, which field and which
/// bound. It carries coordinates only, never source content or the place of
/// the replaced value inside the field.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct BoundedUnit {
    /// The unit's session ID, when known.
    pub session_id: Option<String>,
    /// The unit's native ID.
    pub native_id: String,
    /// The unit's position in the source.
    pub source_sequence: u64,
    /// The tool field that was replaced.
    pub target: BoundedTarget,
    /// The bound that was exceeded.
    pub dimension: BoundDimension,
}

impl BoundedUnit {
    fn new(session_id: Option<String>, native_id: String, record: BoundedRecord) -> Self {
        Self {
            session_id,
            native_id,
            source_sequence: record.source_sequence,
            target: record.target,
            dimension: record.dimension,
        }
    }
}

/// Bounded units of a source projected as a whole, by the coordinates of the
/// observations that carry replaced values.
fn bounded_units(observations: &[CanonicalObservationV2]) -> Vec<BoundedUnit> {
    let mut units: Vec<BoundedUnit> = Vec::new();
    for observation in observations {
        let source = observation.source();
        let sequence = source.source_sequence().unwrap_or_default();
        for record in bounded_records(sequence, std::slice::from_ref(observation)) {
            let unit = BoundedUnit::new(
                observation.session_id().map(|id| id.value().to_owned()),
                source.native_id().unwrap_or_default().to_owned(),
                record,
            );
            if !units.contains(&unit) {
                units.push(unit);
            }
        }
    }
    units
}

/// One source projection owns this collector; capacity is checked before each
/// canonical observation is retained, not after an adapter returns its batch.
pub(crate) struct CanonicalCollector {
    observations: Vec<CanonicalObservationV2>,
    retained_bytes: usize,
    limit: usize,
}

impl Default for CanonicalCollector {
    fn default() -> Self {
        Self {
            observations: Vec::new(),
            retained_bytes: 0,
            limit: telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES,
        }
    }
}

impl CanonicalCollector {
    /// A source-wide collector whose retention budget scales with the source.
    pub(crate) fn scaled(scale: telltale_schema::observation::SourceScale) -> Self {
        Self::limited(scale.apply(telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES))
    }

    /// A collector that holds at most `limit` retained bytes.
    pub(crate) fn limited(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    pub(crate) fn push(
        &mut self,
        observation: CanonicalObservationV2,
    ) -> Result<(), telltale_schema::observation::ObservationError> {
        use telltale_schema::observation::{ObservationError, ValidationCode};
        let bytes = self
            .retained_bytes
            .checked_add(observation.retained_byte_len())
            .filter(|bytes| *bytes <= self.limit)
            .ok_or_else(|| {
                ObservationError::from_validation_code(ValidationCode::UnboundedValue)
            })?;
        self.observations.push(observation);
        self.retained_bytes = bytes;
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<CanonicalObservationV2> {
        self.observations
    }
}

/// The projection of a source whose records map on their own.
#[derive(Debug)]
pub(crate) struct RecordProjection {
    pub(crate) observations: Vec<CanonicalObservationV2>,
    /// Records left out by themselves, wholly or in part; every other record
    /// was still mapped.
    pub(crate) quarantined: Vec<QuarantinedRecord>,
    /// Records mapped with over-bound tool values replaced; never quarantined.
    pub(crate) bounded: Vec<BoundedRecord>,
    /// The first failure that was contained. It is the source's, if none of its
    /// records can be read: then its format is unknown, not one record wrong.
    pub(crate) contained: Option<CanonicalError>,
}

/// How much of a record has to map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reading {
    /// The whole record, or none of it.
    Whole,
    /// Each part that maps by itself, after the whole record did not: a call or
    /// result is not lost with the message it is in, nor with another one.
    Parts,
}

/// The texts of a message that is read in parts, as one text.
pub(crate) fn readable_text<'a>(
    texts: impl IntoIterator<Item = Option<&'a str>>,
) -> Option<String> {
    let texts = texts.into_iter().flatten().collect::<Vec<_>>();
    (!texts.is_empty()).then(|| texts.join("\n"))
}

/// Coordinates of a record that did not map as a whole, never its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuarantinedRecord {
    pub(crate) source_sequence: u64,
    pub(crate) code: &'static str,
    pub(crate) bound: Option<CanonicalBoundContext>,
    /// The parts of the record that map by themselves were projected.
    pub(crate) partial: bool,
}

/// Maps records one at a time. The adapter owns the mapping of a record and
/// under which code a failure quarantines it (`quarantine_code`); any other
/// failure of its mapping is damage. A missing owner in a file with one, and the
/// source-wide retained budget, fail the source.
pub(crate) struct RecordProjector {
    observations: CanonicalCollector,
    quarantined: Vec<QuarantinedRecord>,
    bounded: Vec<BoundedRecord>,
    quarantine_code: fn(&CanonicalError) -> Option<&'static str>,
    /// Contains nothing, as a hook journal is read (see [`containment`]).
    strict: bool,
    /// One record names the session of all others: a record without one means
    /// that record is not understood, not this one.
    owned_by_file: bool,
    /// See [`RecordProjection::contained`].
    contained: Option<CanonicalError>,
}

impl RecordProjector {
    pub(crate) fn new(
        retained_limit: usize,
        quarantine_code: fn(&CanonicalError) -> Option<&'static str>,
    ) -> Self {
        Self {
            observations: CanonicalCollector::limited(retained_limit),
            quarantined: Vec::new(),
            bounded: Vec::new(),
            quarantine_code,
            strict: false,
            owned_by_file: false,
            contained: None,
        }
    }

    /// Fails on every record `quarantine_code` does not name.
    pub(crate) fn strict(self, strict: bool) -> Self {
        Self { strict, ..self }
    }

    pub(crate) fn owned_by_file(self) -> Self {
        Self {
            owned_by_file: true,
            ..self
        }
    }

    /// Projects one record into its own collector, in parts where the whole
    /// does not map, and returns whether it mapped as a whole.
    pub(crate) fn record(
        &mut self,
        source_sequence: u64,
        project: impl Fn(Reading, &mut CanonicalCollector) -> Result<(), CanonicalError>,
    ) -> Result<bool, CanonicalError> {
        let mut unit = CanonicalCollector::default();
        let Err(error) = project(Reading::Whole, &mut unit) else {
            self.retain(source_sequence, unit)?;
            return Ok(true);
        };
        let Some(mut code) = (self.quarantine_code)(&error).or_else(|| self.contain(&error)) else {
            return Err(error);
        };
        let mut parts = CanonicalCollector::default();
        let partial = !self.strict
            && project(Reading::Parts, &mut parts).is_ok()
            && !parts.observations.is_empty();
        if partial {
            self.retain(source_sequence, parts)?;
            if code == UNREADABLE_RECORD {
                code = UNUSABLE_CONTENT;
            }
        }
        self.quarantined.push(QuarantinedRecord {
            source_sequence,
            code,
            bound: match &error {
                CanonicalError::Observation(error) => error.bound_context(),
                CanonicalError::Mapping { .. } => None,
            },
            partial,
        });
        Ok(false)
    }

    fn retain(
        &mut self,
        source_sequence: u64,
        unit: CanonicalCollector,
    ) -> Result<(), CanonicalError> {
        let unit = unit.finish();
        self.bounded.extend(bounded_records(source_sequence, &unit));
        for observation in unit {
            self.observations.push(observation)?;
        }
        Ok(())
    }

    /// Lists a record that mapped as a whole under `code` if a value of it was
    /// replaced for its size.
    pub(crate) fn replaced_is_lost(&mut self, source_sequence: u64, code: &'static str) {
        let listed = |last: Option<u64>| last == Some(source_sequence);
        if listed(self.bounded.last().map(|unit| unit.source_sequence))
            && !listed(self.quarantined.last().map(|unit| unit.source_sequence))
        {
            self.quarantined.push(QuarantinedRecord {
                source_sequence,
                code,
                bound: None,
                partial: true,
            });
        }
    }

    /// The code of a failure that is its own record's only.
    fn contain(&mut self, error: &CanonicalError) -> Option<&'static str> {
        if self.strict {
            return None;
        }
        let code = Some(containment::excluding_code(error))
            .filter(|code| !self.owned_by_file || *code != MISSING_SESSION_ID)?;
        self.contained.get_or_insert_with(|| error.clone());
        Some(code)
    }

    pub(crate) fn finish(self) -> Result<RecordProjection, CanonicalError> {
        Ok(RecordProjection {
            observations: self.observations.finish(),
            quarantined: self.quarantined,
            bounded: self.bounded,
            contained: self.contained,
        })
    }
}

/// Progress names its coordinate space: an OpenCode v2 `session_message`
/// high-water never resumes, regress-checks or skips another store's history.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AcquisitionProgress {
    None,
    /// The retired legacy `message`/`part` store's part high-water. No
    /// acquisition returns it: that store is no longer read and fails as
    /// [`AcquisitionError::RetiredFormat`]. Kept for API stability.
    OpenCodeSqlite {
        part_max_time_updated: Option<i64>,
    },
    /// OpenCode v2 `session_v2`/`session_message` store: the `time_updated`
    /// high-water of the evaluated window. `window_complete` is false when the
    /// row limit or retained budget cut the selection. Continue strictly after
    /// this raw cut while keeping a higher evaluated checkpoint separate.
    OpenCodeSessionMessages {
        message_max_time_updated: Option<i64>,
        window_complete: bool,
    },
}

pub(crate) const SQLITE_PART_LIMIT: i64 = 5_000;
/// A resumed OpenCode read re-reads messages updated within this window before
/// the prior high-water, so late or same-millisecond updates are not missed.
pub const OPENCODE_SQLITE_RESUME_OVERLAP_MS: i64 = 10 * 60 * 1_000;
/// Rows an incremental OpenCode read may select in one window.
pub const OPENCODE_SQLITE_RESUME_PART_LIMIT: i64 = 25_000;

/// Read controls for an OpenCode v2 store. Only the `message_*` controls
/// apply. `part_*` and `resume_high_water` were the controls of the retired
/// legacy `message`/`part` store; they are kept for API stability and have no
/// effect, because that store is no longer read.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct OpenCodeSqliteReadOptions {
    /// No effect (retired legacy part control).
    pub part_min_time_updated: Option<i64>,
    /// No effect (retired legacy part control).
    pub part_limit: i64,
    /// No effect (retired legacy part control).
    pub resume_high_water: Option<i64>,
    /// Inclusive `session_message.time_updated` lower bound for an incremental
    /// OpenCode v2 read; `None` selects the newest `message_limit` rows.
    pub message_min_time_updated: Option<i64>,
    pub message_limit: i64,
    /// When set, the store's newest message must still be updated at or
    /// after this high-water; otherwise the read fails as
    /// [`AcquisitionError::ResumeRegressed`] before selecting messages. Set by
    /// callers that hold a resume position.
    pub message_resume_high_water: Option<i64>,
    /// Retained-semantics budget for one OpenCode v2 window, at most the
    /// source-wide budget; `None` uses the source-wide budget. Callers lower
    /// it when evaluating a full window would exceed their work budget. The
    /// first whole timestamp group may exceed this adaptive target, but never
    /// the source-wide budget: a cursor cannot continue inside that group.
    pub message_window_bytes: Option<usize>,
}

impl OpenCodeSqliteReadOptions {
    /// Sets only the retired legacy part controls, which have no effect: an
    /// OpenCode v2 store reads its bootstrap selection. Kept for API
    /// stability; use [`Self::resume_session_messages_after`].
    pub fn resume_after(high_water: i64) -> Self {
        Self {
            part_min_time_updated: Some(
                high_water.saturating_sub(OPENCODE_SQLITE_RESUME_OVERLAP_MS),
            ),
            part_limit: OPENCODE_SQLITE_RESUME_PART_LIMIT,
            resume_high_water: Some(high_water),
            ..Self::default()
        }
    }

    /// Continue a cut OpenCode v2 window strictly after its raw cut,
    /// without the overlap, so a backlog drains even when one window cannot
    /// hold the overlap. Retain any higher `message_resume_high_water` as the
    /// regression floor; the cut may be below that checkpoint. Resume with
    /// [`Self::resume_session_messages_after`] once a window reports itself complete.
    pub fn continue_session_messages_after(self, cut: i64) -> Self {
        Self {
            message_min_time_updated: Some(cut.saturating_add(1)),
            message_limit: OPENCODE_SQLITE_RESUME_PART_LIMIT,
            message_resume_high_water: Some(
                self.message_resume_high_water
                    .map_or(cut, |floor| floor.max(cut)),
            ),
            ..self
        }
    }

    /// Every OpenCode v2 message from the earliest, for a forensic history
    /// read; a cut selection is drained with
    /// [`Self::continue_session_messages_after`].
    pub fn session_message_history(self) -> Self {
        Self {
            message_min_time_updated: Some(i64::MIN),
            message_limit: OPENCODE_SQLITE_RESUME_PART_LIMIT,
            message_resume_high_water: None,
            ..self
        }
    }

    /// Resume an OpenCode v2 checkpoint with the shared ten-minute overlap,
    /// incremental row limit and regression check.
    pub fn resume_session_messages_after(self, high_water: i64) -> Self {
        Self {
            message_min_time_updated: Some(
                high_water.saturating_sub(OPENCODE_SQLITE_RESUME_OVERLAP_MS),
            ),
            message_limit: OPENCODE_SQLITE_RESUME_PART_LIMIT,
            message_resume_high_water: Some(high_water),
            ..self
        }
    }
}

impl Default for OpenCodeSqliteReadOptions {
    fn default() -> Self {
        Self {
            part_min_time_updated: None,
            part_limit: SQLITE_PART_LIMIT,
            resume_high_water: None,
            message_min_time_updated: None,
            message_limit: SQLITE_PART_LIMIT,
            message_resume_high_water: None,
            message_window_bytes: None,
        }
    }
}

/// One cursor stream position of a resumable source: a monotone checkpoint
/// and, for an unfinished window, the raw cut it continues strictly after,
/// which may be below the checkpoint. An older drain carries no cut and
/// replays the stream's overlap instead.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ResumePosition {
    pub stream: &'static str,
    pub checkpoint: i64,
    pub draining: bool,
    pub continue_after: Option<i64>,
}

/// Read controls for one acquisition of a resumable source, opaque to
/// callers. Its adapter builds it from stored positions and interprets it;
/// callers only schedule windows through its methods.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct SourceRead {
    pub(crate) options: OpenCodeSqliteReadOptions,
    /// Below this coordinate only messages that have parts are selected.
    pub(crate) parts_only_below: Option<i64>,
    /// Start at the earliest message, whatever the lower bound, when the store
    /// has parts.
    pub(crate) finds_unread_parts: bool,
    /// Another window of a scan that already read one.
    pub(crate) continues: bool,
}

impl SourceRead {
    pub(crate) const fn new(options: OpenCodeSqliteReadOptions) -> Self {
        Self {
            options,
            parts_only_below: None,
            finds_unread_parts: false,
            continues: false,
        }
    }

    /// The controls this read carries, for inspection only; a read is built
    /// by its adapter's [`ResumeDescriptor`].
    #[doc(hidden)]
    pub fn options(self) -> OpenCodeSqliteReadOptions {
        self.options
    }
}

/// A source whose progress resumes from stored positions: its exact identity,
/// its cursor streams (some of them read in bounded windows), and its
/// adapter's read construction and token position codec. Callers keep state,
/// locking, staging, delivery and window scheduling.
pub struct ResumeDescriptor {
    source: NativeSource,
    kind: SourceKind,
    streams: &'static [&'static str],
    windowed_streams: &'static [&'static str],
    bootstrap: fn() -> SourceRead,
    history: fn() -> SourceRead,
    resume: fn(&[ResumePosition]) -> SourceRead,
    encode: fn(ResumePosition) -> String,
    decode: fn(&str) -> Option<ResumePosition>,
}

/// Every resumable source.
pub const RESUMABLE_SOURCES: &[&ResumeDescriptor] =
    &[&crate::sources::opencode::resume::DESCRIPTOR];

/// The resumable source with exactly this client, source ID and kind.
pub fn resume_descriptor(source: &Source) -> Option<&'static ResumeDescriptor> {
    RESUMABLE_SOURCES
        .iter()
        .copied()
        .find(|descriptor| descriptor.matches(source))
}

impl ResumeDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        source: NativeSource,
        kind: SourceKind,
        streams: &'static [&'static str],
        windowed_streams: &'static [&'static str],
        bootstrap: fn() -> SourceRead,
        history: fn() -> SourceRead,
        resume: fn(&[ResumePosition]) -> SourceRead,
        encode: fn(ResumePosition) -> String,
        decode: fn(&str) -> Option<ResumePosition>,
    ) -> Self {
        Self {
            source,
            kind,
            streams,
            windowed_streams,
            bootstrap,
            history,
            resume,
            encode,
            decode,
        }
    }

    fn matches(&self, source: &Source) -> bool {
        source.client == self.source.client()
            && source.kind == self.kind
            && source.source_id == self.source.source_id()
    }

    pub fn client(&self) -> ClientId {
        self.source.client()
    }

    pub fn source_id(&self) -> &'static str {
        self.source.source_id()
    }

    /// Cursor stream names, as stored in scanner state.
    pub fn streams(&self) -> &'static [&'static str] {
        self.streams
    }

    /// The windowed stream that reads advance: the last of
    /// [`Self::windowed_streams`].
    pub fn windowed_stream(&self) -> &'static str {
        self.windowed_streams[self.windowed_streams.len() - 1]
    }

    /// The streams read in bounded windows, whose cut may continue below their
    /// checkpoint, oldest first. They measure the same coordinate; a later
    /// one reads everything an earlier one reads, and more. Only the last one
    /// is advanced; a stored position of another comes from an older release.
    pub fn windowed_streams(&self) -> &'static [&'static str] {
        self.windowed_streams
    }

    /// The streams whose position `stream` takes over: its first checkpoint
    /// starts from theirs, and they are done once it has a position.
    pub fn superseded_by(&self, stream: &str) -> &'static [&'static str] {
        self.windowed_streams
            .iter()
            .position(|windowed| *windowed == stream)
            .map_or(&[], |index| &self.windowed_streams[..index])
    }

    /// The bounded bootstrap read, for a source without stored positions.
    pub fn bootstrap(&self) -> SourceRead {
        (self.bootstrap)()
    }

    /// A forensic read of the windowed streams from their earliest entry.
    pub fn history(&self) -> SourceRead {
        (self.history)()
    }

    /// The read resuming stored positions. Each applies only to its own
    /// stream, and a missing stream reads its bounded bootstrap selection.
    pub fn resume(&self, positions: &[ResumePosition]) -> SourceRead {
        (self.resume)(positions)
    }

    /// The position text of a resume token.
    pub fn encode(&self, position: ResumePosition) -> String {
        (self.encode)(position)
    }

    /// Parse canonical position text; anything else is `None`.
    pub fn decode(&self, text: &str) -> Option<ResumePosition> {
        (self.decode)(text)
    }
}

/// Acquire a resumable source with explicit read controls. Identity and kind
/// are checked as [`acquire_opencode_sqlite`] checks them.
pub fn acquire_resumable(
    source: &Source,
    options: AcquisitionOptions,
    read: SourceRead,
) -> Result<AcquisitionBatch, AcquisitionError> {
    acquire_opencode_read(source, options, read)
}

#[derive(Clone)]
pub struct AcquisitionOptions {
    pub observed_at: ObservedAt,
    transcript_positions: Option<TranscriptOrderBudget>,
}

impl AcquisitionOptions {
    pub fn new(observed_at: ObservedAt) -> Self {
        Self {
            observed_at,
            transcript_positions: None,
        }
    }

    /// Also report [`AcquisitionBatch::transcript_positions`], spending
    /// `order` on the proof they need. It changes nothing else of an
    /// acquisition, its failures included: a position that cannot be proved is
    /// left out.
    #[doc(hidden)]
    pub fn with_transcript_positions(self, order: &TranscriptOrderBudget) -> Self {
        Self {
            transcript_positions: Some(order.clone()),
            ..self
        }
    }
}

/// Why a source could not be acquired. Closed and content-free; see
/// [`AcquisitionError::code`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum AcquisitionError {
    /// The `(client, source_id)` pair is not supported.
    UnsupportedSourceIdentity,
    /// The source kind does not match its identity.
    SourceKindMismatch,
    /// The source could not be read.
    SourceRead,
    /// The source identity is supported, but its acquisition was not compiled into
    /// this build (OpenCode without `opencode-sqlite`, a hook journal without
    /// `hook-journal`). No source I/O is attempted.
    CapabilityNotCompiled,
    /// A resumed OpenCode read found the store older than the resume high-water
    /// (restored or replaced, or newest messages deleted, including by session
    /// deletion). Recover with a read that carries no resume position.
    ResumeRegressed,
    /// The store does not hold a complete supported native schema (for
    /// OpenCode, both v2 tables with their required columns). No other schema
    /// is read in its place.
    UnsupportedSourceSchema,
    /// The store is a retired harness format, recognized from schema metadata
    /// alone and never read: `format` is a
    /// [`RetiredSourceFormat`](crate::retired::RetiredSourceFormat) code, such
    /// as `opencode_message_part` for OpenCode's older `message`/`part` store.
    /// A coverage limitation the host may report, distinct from
    /// [`Self::UnsupportedSourceSchema`]; nothing in the store was evaluated.
    RetiredFormat { format: &'static str },
    /// A bounded or transcript read failed for this reason.
    BoundedSourceRead(BoundedReadError),
    /// A session attestation is not valid.
    InvalidAttestation,
    /// A native record names more than one session.
    ConflictingSessionOwnership,
    /// A native contribution is not valid. No acquisition fails with this error:
    /// a session store skips such a fact and counts it in
    /// [`AcquisitionBatch::skipped_contributions`], and a hook journal leaves
    /// the call out as a [`QuarantinedUnit`] with this error's code.
    InvalidContribution,
    /// Native contributions exceed capacity. Returned for a hook journal alone:
    /// elsewhere a fact without room is skipped and counted in the same way.
    ContributionCapacity,
    /// Session attestations exceed capacity. No source fails with this any more:
    /// sessions past the limit are counted outside session scope.
    AttestationCapacity,
    /// Native accounting overflowed.
    AccountingOverflow,
    /// Mapping to canonical observations failed with `code`.
    CanonicalMapping { code: &'static str },
    /// Canonical validation failed with `code`.
    CanonicalValidation { code: &'static str },
    /// A canonical value exceeded a bound.
    CanonicalBoundValidation { context: CanonicalBoundContext },
    /// A transcript of this store is read one session at a time, and no
    /// session was named.
    TranscriptSessionRequired,
    /// This store shape gives transcript records no order that stays stable
    /// while the store grows (a session whose `seq` is missing or repeated).
    TranscriptOrderUnavailable,
}

impl AcquisitionError {
    /// The closed failure code.
    pub fn code(self) -> &'static str {
        match self {
            Self::UnsupportedSourceIdentity => "unsupported_source_identity",
            Self::SourceKindMismatch => "source_kind_mismatch",
            Self::SourceRead => "source_read",
            Self::CapabilityNotCompiled => "capability_not_compiled",
            Self::ResumeRegressed => "resume_regressed",
            Self::UnsupportedSourceSchema => "unsupported_source_schema",
            Self::RetiredFormat { .. } => "retired_source_format",
            Self::BoundedSourceRead(reason) => reason.code(),
            Self::InvalidAttestation => "invalid_session_attestation",
            Self::ConflictingSessionOwnership => "conflicting_session_ownership",
            Self::InvalidContribution => "invalid_native_contribution",
            Self::ContributionCapacity => "native_contribution_capacity",
            Self::AttestationCapacity => "session_attestation_capacity",
            Self::AccountingOverflow => "native_accounting_overflow",
            Self::CanonicalMapping { code } | Self::CanonicalValidation { code } => code,
            Self::CanonicalBoundValidation { .. } => "unbounded_value",
            Self::TranscriptSessionRequired => "transcript_session_required",
            Self::TranscriptOrderUnavailable => "transcript_order_unavailable",
        }
    }

    /// The exceeded bound, for a bound failure.
    pub fn bound_context(self) -> Option<CanonicalBoundContext> {
        match self {
            Self::CanonicalBoundValidation { context } => Some(context),
            _ => None,
        }
    }
}

impl fmt::Display for AcquisitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AcquisitionError {}

/// Acquire a migrated identity with default source read controls.
pub fn acquire_source(
    source: &Source,
    options: AcquisitionOptions,
) -> Result<AcquisitionBatch, AcquisitionError> {
    acquire_source_impl(source, options, SourceAccess::ByName, None)
}

/// Acquire a source whose path is already resolved: a canonical path, as from
/// `std::fs::canonicalize`, which no link names. Same limits, semantics and
/// errors as [`acquire_source`], but the file is opened by walking that path
/// from the filesystem root through directory handles without following any
/// link, and without blocking. A link, FIFO or replacement that appears after
/// the path was resolved is an unreadable source (`source_read`) rather than
/// being followed, so the bytes read belong to the resolved file. A path that
/// still contains a link is refused the same way: resolve it first.
/// OpenCode SQLite is unchanged: SQLite resolves links and opens its journal
/// files by name.
pub fn acquire_resolved_source(
    source: &Source,
    options: AcquisitionOptions,
) -> Result<AcquisitionBatch, AcquisitionError> {
    acquire_source_impl(source, options, SourceAccess::Resolved, None)
}

/// Finite direct JSONL read controls for on-demand investigation. These do not
/// alter production scanning or enable retired source identities.
#[derive(Debug, Clone, Copy)]
pub struct DirectReadLimits {
    pub bytes: usize,
    pub records: usize,
    pub json_depth: usize,
}

impl Default for DirectReadLimits {
    fn default() -> Self {
        Self {
            bytes: 8 * 1024 * 1024,
            records: 8192,
            json_depth: 64,
        }
    }
}

impl DirectReadLimits {
    pub fn is_valid(self) -> bool {
        let max = Self::default();
        self.bytes > 0
            && self.bytes <= max.bytes
            && self.records > 0
            && self.records <= max.records
            && self.json_depth > 0
            && self.json_depth <= max.json_depth
    }
}

/// A bounded direct read of a source coordinate under its discovery root.
#[derive(Clone, Copy)]
pub(crate) struct DirectRead<'a> {
    pub(crate) root: &'a telltale_discover::discovery::DiscoveryRoot,
    pub(crate) limits: DirectReadLimits,
}

/// A transcript read: production bounds, except that the caller may lower the
/// source byte bound, and no link is followed.
#[derive(Clone, Copy)]
pub(crate) struct AnchoredRead<'a> {
    /// Open under this discovery root's trust anchors; `None` walks an
    /// already-resolved path from the filesystem root.
    pub(crate) root: Option<&'a telltale_discover::discovery::DiscoveryRoot>,
    pub(crate) max_bytes: usize,
}

/// How a JSONL or log source coordinate is opened.
#[derive(Clone, Copy)]
pub(crate) enum SourceAccess<'a> {
    /// Production read by name: links are followed, as for any `File::open`.
    ByName,
    /// Production read of an already-resolved path, walked without links.
    Resolved,
    /// Bounded investigation read under a discovery root.
    Direct(DirectRead<'a>),
    /// Transcript read (see `transcript::acquire_transcript`).
    Anchored(AnchoredRead<'a>),
}

impl SourceAccess<'_> {
    pub(crate) fn limits(self) -> Option<DirectReadLimits> {
        match self {
            Self::Direct(direct) => Some(direct.limits),
            Self::ByName | Self::Resolved | Self::Anchored(_) => None,
        }
    }

    /// Whether a read failure other than a limit keeps its bounded reason code.
    fn reports_bounded_reason(self) -> bool {
        matches!(self, Self::Direct(_) | Self::Anchored(_))
    }
}

/// Same authoritative dispatcher and native mapping, with a bounded direct-file
/// reader. Non-JSONL identities fail before I/O; OpenCode investigation is deferred.
///
/// `root` is the discovery root the source belongs to, as passed to bounded
/// discovery (a directory or a profile). The file is opened under the same trust
/// anchors, whether the coordinate was discovered or supplied by the caller:
/// the approved root is resolved once (aliases at or above it are accepted),
/// and no link below it is followed, at the file or any ancestor. A coordinate
/// outside every approved root is walked strictly from the filesystem root, so
/// no link anywhere in its path is followed. A refused link is
/// `non_regular_source`. The source path itself is
/// never rewritten, so its identity is unchanged.
pub fn acquire_source_bounded(
    root: impl Into<telltale_discover::discovery::DiscoveryRoot>,
    source: &Source,
    options: AcquisitionOptions,
    limits: DirectReadLimits,
) -> Result<AcquisitionBatch, AcquisitionError> {
    let root = &root.into();
    if !limits.is_valid() {
        return Err(AcquisitionError::BoundedSourceRead(
            BoundedReadError::LimitExceeded,
        ));
    }
    acquire_source_impl(
        source,
        options,
        SourceAccess::Direct(DirectRead { root, limits }),
        None,
    )
}

/// `injected`, which only a transcript read passes, receives the user messages
/// the harness wrote itself. No observation carries that, so detection and
/// identity cannot depend on it.
fn acquire_source_impl(
    source: &Source,
    options: AcquisitionOptions,
    access: SourceAccess<'_>,
    injected: Option<&mut transcript::InjectedTexts>,
) -> Result<AcquisitionBatch, AcquisitionError> {
    let limits = access.limits();
    // The hook-journal identity of a client (`ClientId::hook_journal_source_id`)
    // reads as the journal of any client does, under its own identity. Hooks
    // only ever read a window by name, never bounded.
    let hook_journal = source.client.owns_hook_journal(&source.source_id);
    if hook_journal {
        if limits.is_some() || matches!(access, SourceAccess::Anchored(_)) {
            return Err(AcquisitionError::UnsupportedSourceIdentity);
        }
        #[cfg(not(feature = "hook-journal"))]
        return Err(AcquisitionError::CapabilityNotCompiled);
    }
    let reader = if hook_journal {
        ClientId::Claude
    } else {
        source.client
    };
    let expected_kind = match (source.client, source.source_id.as_str()) {
        _ if hook_journal => SourceKind::Jsonl,
        (ClientId::Claude, "claude.projects")
        | (ClientId::Codex, "codex.sessions")
        | (ClientId::Copilot, SESSION_EVENTS_ID)
        | (ClientId::OpenClaw, "openclaw.agents")
        | (ClientId::Qwen, "qwen.projects")
        | (ClientId::Pi, "pi.sessions") => SourceKind::Jsonl,
        (ClientId::Codex, "codex.archived_sessions") => SourceKind::ArchivedJsonl,
        (ClientId::Codex, "codex.headless_sessions") => SourceKind::HeadlessJsonl,
        (ClientId::OpenClaw, "openclaw.sqlite") => {
            // Bounded investigation reads of the agent store are not
            // supported; transcript reads have their own path.
            if limits.is_some() || matches!(access, SourceAccess::Anchored(_)) {
                return Err(AcquisitionError::UnsupportedSourceIdentity);
            }
            SourceKind::Sqlite
        }
        (ClientId::OpenCode, "opencode.sqlite") => {
            // Bounded and transcript reads of the store have their own paths.
            if limits.is_some() || matches!(access, SourceAccess::Anchored(_)) {
                return Err(AcquisitionError::UnsupportedSourceIdentity);
            }
            return acquire_opencode_sqlite(source, options, OpenCodeSqliteReadOptions::default());
        }
        _ => return Err(AcquisitionError::UnsupportedSourceIdentity),
    };
    if source.kind != expected_kind {
        return Err(AcquisitionError::SourceKindMismatch);
    }

    // The stored `seq` of each row of an OpenClaw store, by `source_sequence`,
    // and the sessions its transcript read does not reach.
    let mut stored_seqs = None;
    let mut row_times = None;
    let accounting = if hook_journal {
        AccountingBuilder::for_hook_journal
    } else {
        AccountingBuilder::default
    };
    let (acquired, source_scale) = match reader {
        ClientId::Claude => {
            let mut canonical = ClaudeCanonicalOptions::new(options.observed_at);
            if hook_journal {
                canonical = canonical
                    .with_adapter(
                        ClientId::HOOK_JOURNAL_ADAPTER_TYPE,
                        source.client.hook_journal_source_id(),
                    )
                    .with_tool_table(source.client)
                    // Strict on purpose: the hooks runtime projects a call it
                    // cannot evaluate whole, so a journal call over a bound is
                    // quarantined and never read as evaluated with a value
                    // replaced.
                    .with_strict_values();
            }
            acquire_jsonl_records(
                source,
                access,
                accounting,
                ClaudeReader::new(source, access, hook_journal),
                |records, retained_limit| {
                    canonical.retained_limit = retained_limit;
                    project_claude_native_records(records, &canonical)
                },
            )?
        }
        ClientId::Codex => {
            let mut canonical = CodexCanonicalOptions::new(options.observed_at);
            acquire_jsonl_records(
                source,
                access,
                accounting,
                CodexReader::new(source),
                |records, retained_limit| {
                    canonical.retained_limit = retained_limit;
                    project_codex_native_records(records, &canonical)
                },
            )?
        }
        ClientId::OpenClaw | ClientId::Qwen if source.kind != SourceKind::Sqlite => {
            let adapter = if source.client == ClientId::Qwen {
                &crate::sources::qwen::native::ADAPTER
            } else {
                &crate::sources::openclaw::native::ADAPTER
            };
            let mut canonical = EnvelopeCanonicalOptions::new(adapter, options.observed_at);
            acquire_jsonl_records(
                source,
                access,
                accounting,
                EnvelopeReader::new(adapter),
                |records, retained_limit| {
                    canonical.retained_limit = retained_limit;
                    project_envelope_records(records, &canonical)
                },
            )?
        }
        ClientId::Pi => {
            let mut canonical = PiCanonicalOptions::new(options.observed_at);
            acquire_jsonl_records(
                source,
                access,
                accounting,
                PiReader::new(),
                |records, retained_limit| {
                    canonical.retained_limit = retained_limit;
                    project_pi_native_records(records, &canonical)
                },
            )?
        }
        // The OpenClaw agent store holds Pi session entries (see `openclaw::sqlite`).
        ClientId::OpenClaw => {
            let mut quarantined = Vec::new();
            let (records, bytes, mut canonical) = openclaw_sqlite_records(
                source,
                &options,
                &mut quarantined,
                &mut stored_seqs,
                &mut row_times,
            )?;
            let source_scale = SourceScale::for_source_bytes(bytes);
            let mut acquired = acquire_native_records(
                records,
                source_scale.apply(telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES),
                |records, retained_limit| {
                    canonical.retained_limit = retained_limit;
                    project_pi_native_records(records, &canonical)
                },
            )?;
            quarantined.append(&mut acquired.quarantined);
            acquired.quarantined = quarantined;
            (acquired, source_scale)
        }
        ClientId::Copilot => {
            let mut events = Vec::new();
            let mut undecoded = std::collections::BTreeSet::new();
            let bytes = crate::source_read::each_jsonl_value(source, access, false, |event| {
                if event.is_none() {
                    undecoded.insert(events.len());
                }
                events.push(event.unwrap_or_default());
            })
            .map_err(|error| map_source_read(error, access))?;
            let source_scale = SourceScale::for_source_bytes(bytes);
            let mut accounting = accounting();
            let mut quarantined = Vec::new();
            let observations = session_events::project(
                &events,
                &undecoded,
                &options.observed_at,
                source_scale,
                &mut accounting,
                &mut quarantined,
            )?;
            let acquired = AcquiredRecords {
                injected: (0..)
                    .zip(events.iter().map(session_events::injected))
                    .filter_map(|(sequence, label)| Some((sequence, label?)))
                    .collect(),
                bounded: bounded_units(&observations),
                observations,
                accounting,
                quarantined,
            };
            (acquired, source_scale)
        }
        _ => unreachable!("exact acquisition identity was validated"),
    };
    let AcquiredRecords {
        observations,
        mut accounting,
        quarantined,
        bounded,
        injected: labels,
    } = acquired;
    if let Some(injected) = injected {
        injected.extend(labels);
    }
    if limits.is_some_and(|limits| observations.len() > limits.records) {
        return Err(AcquisitionError::BoundedSourceRead(
            BoundedReadError::LimitExceeded,
        ));
    }
    // A unit evaluated without some of its values leaves evidence
    // unevaluated, as a quarantined unit does.
    let more_sessions = accounting.take_more_sessions();
    let (mut accounting, skipped_contributions) =
        accounting.finish(if quarantined.is_empty() && bounded.is_empty() {
            AccountingCoverage::CompleteSource
        } else {
            AccountingCoverage::PartialSource
        });
    accounting.tool_table = crate::tool_operation::count(source.client, &observations);
    Ok(AcquisitionBatch {
        skipped_contributions,
        // Hook journals are not transcripts.
        transcript_positions: if options.transcript_positions.is_none() || hook_journal {
            TranscriptPositions::Unknown
        } else {
            stored_seqs.map_or(TranscriptPositions::Index, |(seqs, unfound)| {
                TranscriptPositions::Rows {
                    positions: transcript::openclaw_positions(&observations, |row| {
                        seqs.get(usize::try_from(row).ok()?).copied().flatten()
                    }),
                    unfound,
                }
            })
        },
        observations,
        progress: AcquisitionProgress::None,
        // Quarantined units were counted as records but not as activity.
        accounting,
        quarantined,
        bounded,
        message_overlap_from: None,
        row_times,
        more_sessions,
        source_scale,
    })
}

type StoredSeqs = (Vec<Option<u64>>, std::collections::BTreeSet<String>);

/// The OpenClaw agent store's Pi entries, with the rows it did not read
/// added to `quarantined` and, when `options` ask for transcript positions,
/// each row's stored `seq` and the sessions its transcript read does not
/// reach in `stored_seqs`. The store is read by session, so `row_times` says when
/// each row was created; a time after this scan is none.
#[cfg(feature = "opencode-sqlite")]
fn openclaw_sqlite_records(
    source: &Source,
    options: &AcquisitionOptions,
    quarantined: &mut Vec<QuarantinedUnit>,
    stored_seqs: &mut Option<StoredSeqs>,
    row_times: &mut Option<Vec<Option<i64>>>,
) -> Result<
    (
        Vec<crate::sources::pi::native::PiNativeRecord>,
        usize,
        PiCanonicalOptions,
    ),
    AcquisitionError,
> {
    let read = crate::sources::openclaw::sqlite::extract_openclaw_sqlite_records(
        source,
        options.transcript_positions.is_some(),
    )
    .map_err(map_store_read)?;
    quarantined.extend(read.quarantined);
    *stored_seqs = read.stored_seqs.map(|seqs| (seqs, read.unfound_sessions));
    let now = OffsetDateTime::parse(options.observed_at.as_str(), &Rfc3339);
    let now = now.map_or(i64::MAX, |now| {
        now.unix_timestamp().saturating_add(1) * 1000
    });
    let times = read.created_at.into_iter();
    *row_times = Some(times.map(|time| time.filter(|time| *time <= now)).collect());
    Ok((
        read.records,
        read.bytes,
        PiCanonicalOptions::new(options.observed_at.clone())
            .with_adapter(crate::sources::openclaw::sqlite::ADAPTER),
    ))
}

#[cfg(not(feature = "opencode-sqlite"))]
fn openclaw_sqlite_records(
    _: &Source,
    _: &AcquisitionOptions,
    _: &mut Vec<QuarantinedUnit>,
    _: &mut Option<StoredSeqs>,
    _: &mut Option<Vec<Option<i64>>>,
) -> Result<
    (
        Vec<crate::sources::pi::native::PiNativeRecord>,
        usize,
        PiCanonicalOptions,
    ),
    AcquisitionError,
> {
    Err(AcquisitionError::CapabilityNotCompiled)
}

/// A read limit and a malformed source keep their class on every read: they are of
/// what the source holds. Any other failure keeps its bounded reason only where the
/// access reports one.
fn map_source_read(error: SourceReadError, access: SourceAccess<'_>) -> AcquisitionError {
    let reason = match error {
        SourceReadError::Bounded(reason) => reason,
        SourceReadError::Json(_) | SourceReadError::SchemaDrift { .. } => {
            BoundedReadError::MalformedSource
        }
        _ => BoundedReadError::Unreadable,
    };
    let of_content = matches!(
        reason,
        BoundedReadError::LimitExceeded | BoundedReadError::MalformedSource
    );
    if of_content || access.reports_bounded_reason() {
        AcquisitionError::BoundedSourceRead(reason)
    } else {
        AcquisitionError::SourceRead
    }
}

/// A SQLite store read failure. SQLite opens a store by name, so it is
/// classified as a production read; a schema the reader refuses keeps its own
/// class.
#[cfg(feature = "opencode-sqlite")]
pub(crate) fn map_store_read(error: SourceReadError) -> AcquisitionError {
    match error {
        SourceReadError::UnsupportedSchema => AcquisitionError::UnsupportedSourceSchema,
        SourceReadError::RetiredFormat(format) => AcquisitionError::RetiredFormat { format },
        error => map_source_read(error, SourceAccess::ByName),
    }
}

/// OpenCode-only bounded reads; these controls are not shared acquisition options.
pub fn acquire_opencode_sqlite(
    source: &Source,
    options: AcquisitionOptions,
    read: OpenCodeSqliteReadOptions,
) -> Result<AcquisitionBatch, AcquisitionError> {
    acquire_opencode_read(source, options, SourceRead::new(read))
}

pub(crate) fn acquire_opencode_read(
    source: &Source,
    options: AcquisitionOptions,
    read: SourceRead,
) -> Result<AcquisitionBatch, AcquisitionError> {
    if source.client != ClientId::OpenCode || source.source_id != "opencode.sqlite" {
        return Err(AcquisitionError::UnsupportedSourceIdentity);
    }
    if source.kind != SourceKind::Sqlite {
        return Err(AcquisitionError::SourceKindMismatch);
    }

    #[cfg(not(feature = "opencode-sqlite"))]
    {
        let _ = (options, read);
        Err(AcquisitionError::CapabilityNotCompiled)
    }
    #[cfg(feature = "opencode-sqlite")]
    {
        use telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES;
        let order = options.transcript_positions.as_ref();
        let extraction =
            extract_opencode_native_source(source, read, order).map_err(|error| match error {
                SourceReadError::ResumeRegressed => AcquisitionError::ResumeRegressed,
                error => map_store_read(error),
            })?;
        let mut accounting = AccountingBuilder::default();
        let mut quarantined = Vec::new();
        let mut bounded = Vec::new();
        let mut message_overlap_from = None;
        let mut positions = Vec::new();
        let unfound = extraction.unfound_sessions;
        let (observations, progress) = {
            // Map rows in update order and end the window on the row
            // boundary where retained semantics would exceed the
            // source-wide budget. Later rows roll to the next window.
            let window_bytes = read
                .window_bytes()
                .map_or(MAX_CANONICAL_RETAINED_BYTES, |bytes| {
                    bytes.min(MAX_CANONICAL_RETAINED_BYTES)
                });
            let mut projector = SessionMessageProjector::new(&options.observed_at)
                .of_format(extraction.unknown_format);
            let mut window = Vec::new();
            let mut retained = 0usize;
            let mut cut = false;
            let first_time = extraction.records.first().map(|first| first.time_updated);
            let mut sessions = std::collections::BTreeSet::new();
            let session_bound = crate::sources::opencode::bounds::bounds().sessions;
            for record in &extraction.records {
                let first_group = Some(record.time_updated) == first_time;
                let session = record.session_id.as_str();
                if sessions.len() >= session_bound && !sessions.contains(session) {
                    if !first_group {
                        cut = true;
                        break;
                    }
                    // The position cannot stop inside this timestamp, so what
                    // no longer fits is reported and passed.
                    window.push((record, Vec::new(), Err((SESSION_CAPACITY_EXCEEDED, None))));
                    continue;
                }
                sessions.insert(session);
                let mut tools = record.tool_accounting();
                let (observations, left_out) =
                    projector.row(record).map_err(map_canonical_error)?;
                let without = left_out
                    .iter()
                    .map(|left| left.child)
                    .collect::<std::collections::HashSet<_>>();
                tools.retain(|tool| !without.contains(&tool.child));
                let replaced = bounded_records(record.seq.unwrap_or_default(), &observations);
                let mut outcome = Ok((observations, replaced, left_out));
                if let Ok((observations, ..)) = &outcome {
                    let bytes = observations
                        .iter()
                        .map(CanonicalObservationV2::retained_byte_len)
                        .fold(0usize, usize::saturating_add);
                    if retained.saturating_add(bytes) > window_bytes {
                        let over = retained.saturating_add(bytes) > MAX_CANONICAL_RETAINED_BYTES;
                        if !window.is_empty() && (!first_group || over && !extraction.parts) {
                            cut = true;
                            break;
                        }
                        if over {
                            // A single row larger than any window, or one that
                            // no longer fits a timestamp the position cannot
                            // stop inside.
                            let code = if bytes > MAX_CANONICAL_RETAINED_BYTES {
                                "unbounded_value"
                            } else {
                                TIMESTAMP_CAPACITY_EXCEEDED
                            };
                            outcome = Err((code, None));
                        } else {
                            // The first cursor-safe timestamp group fits a
                            // reduced target, subject to the hard budget.
                            retained += bytes;
                        }
                    } else {
                        retained += bytes;
                    }
                }
                window.push((record, tools, outcome));
            }
            let window_complete = !cut && !extraction.truncated;
            // The first row this window left out.
            let next = if cut {
                extraction
                    .records
                    .get(window.len())
                    .map(|record| record.time_updated)
            } else {
                extraction.next_time_updated
            };
            let last = window.last().map(|(record, ..)| record.time_updated);
            if !window_complete && next.is_none_or(|next| Some(next) == last) {
                // A cut window ends on a whole `time_updated` group, so
                // continuing strictly after its high-water skips nothing.
                while window.len() > 1
                    && window.last().map(|(record, ..)| record.time_updated) == last
                {
                    window.pop();
                }
                if window.last().map(|(record, ..)| record.time_updated) == last {
                    // One timestamp holds more rows than a whole window.
                    return Err(AcquisitionError::BoundedSourceRead(
                        BoundedReadError::LimitExceeded,
                    ));
                }
            }
            let high_water = if window_complete {
                window.iter().map(|(record, ..)| record.newest).max()
            } else {
                window.last().map(|(record, ..)| record.time_updated)
            };
            if !window_complete {
                // Whole `time_updated` groups from the end, while they
                // hold at most half of this window's rows and of what it
                // retained.
                let bytes = |outcome: &Result<(Vec<CanonicalObservationV2>, _, _), _>| {
                    outcome.as_ref().map_or(0, |(observations, ..)| {
                        observations
                            .iter()
                            .map(CanonicalObservationV2::retained_byte_len)
                            .fold(0usize, usize::saturating_add)
                    })
                };
                let half = window
                    .iter()
                    .map(|(_, _, outcome)| bytes(outcome))
                    .fold(0usize, usize::saturating_add)
                    / 2;
                let mut tail = 0usize;
                let mut group = 0usize;
                let mut index = window.len();
                while index > 0 {
                    let (record, _, outcome) = &window[index - 1];
                    group = group.saturating_add(bytes(outcome));
                    let starts_group =
                        index == 1 || window[index - 2].0.time_updated != record.time_updated;
                    if starts_group {
                        if tail.saturating_add(group) > half
                            || window.len() - (index - 1) > window.len() / 2
                        {
                            break;
                        }
                        tail += group;
                        group = 0;
                        message_overlap_from = Some(record.time_updated);
                    }
                    index -= 1;
                }
            }
            // Rows without a time are part of no position, and never end a window.
            for record in &extraction.untimed {
                let session = record.session_id.as_str();
                let room = sessions.len() < session_bound || sessions.contains(session);
                let outcome = if !room {
                    Err((SESSION_CAPACITY_EXCEEDED, None))
                } else if let Ok((observations, left_out)) = projector.row(record) {
                    let bytes = observations
                        .iter()
                        .map(CanonicalObservationV2::retained_byte_len)
                        .fold(retained, usize::saturating_add);
                    if bytes <= window_bytes {
                        retained = bytes;
                        sessions.insert(session);
                        let replaced =
                            bounded_records(record.seq.unwrap_or_default(), &observations);
                        Ok((observations, replaced, left_out))
                    } else {
                        Err((TIMESTAMP_CAPACITY_EXCEEDED, None))
                    }
                } else {
                    Err((UNREADABLE_RECORD, None))
                };
                let mut tools = record.tool_accounting();
                if let Ok((_, _, left_out)) = &outcome {
                    tools.retain(|tool| !left_out.iter().any(|left| left.child == tool.child));
                }
                window.push((record, tools, outcome));
            }
            // Evaluation and accounting follow source order.
            window.sort_by(|(left, ..), (right, ..)| {
                (&left.session_id, left.seq).cmp(&(&right.session_id, right.seq))
            });
            // Of the store's sessions whose ids are equal once normalized,
            // only the one stored in that form keeps its session scope.
            let ambiguous = ambiguous_sessions(
                window
                    .iter()
                    .map(|(record, ..)| Some(record.session_id.as_str()))
                    .chain(extraction.equal_sessions.iter().map(|id| Some(&**id))),
            );
            let mut collector = CanonicalCollector::default();
            for (record, mut tools, mut outcome) in window {
                let mut session = Some(record.session_id.as_str());
                if session.is_some_and(|id| ambiguous.contains(id)) {
                    session = None;
                    outcome = outcome.and(Err((AMBIGUOUS_SESSION_IDENTITY, None)));
                }
                let kinds = record.accounting_kinds();
                // A session past the bound is not attested, only counted.
                let attested =
                    session.filter(|_| !matches!(outcome, Err((SESSION_CAPACITY_EXCEEDED, _))));
                accounting.record(
                    attested,
                    &Ok(record.attestation.clone()),
                    &kinds,
                    kind_tool_calls(&kinds),
                )?;
                match outcome {
                    Ok((observations, replaced, left_out)) => {
                        quarantined.extend(
                            left_out_kinds(&left_out)
                                .into_iter()
                                .map(|(code, bound)| record.unit(code, bound)),
                        );
                        // A call with replaced values takes no part in
                        // contribution accounting.
                        let children =
                            replaced_children(record.seq.unwrap_or_default(), &observations);
                        tools.retain(|tool| !children.contains(&tool.child));
                        bounded.extend(replaced.into_iter().map(|replaced| {
                            BoundedUnit::new(
                                Some(record.session_id.clone()),
                                record.reported_id().to_owned(),
                                replaced,
                            )
                        }));
                        for tool in &tools {
                            accounting.tool_usage(
                                session,
                                RecordKind::ToolCall,
                                tool.name,
                                tool.timestamp,
                            )?;
                            accounting.contribute(
                                session,
                                RecordKind::ToolCall,
                                tool.name,
                                None,
                                tool.contribution_strings.iter().map(String::as_str),
                            )?;
                        }
                        let row = session
                            .filter(|id| extraction.ordered_sessions.contains(*id))
                            .and_then(|_| {
                                transcript::opencode_row_positions(record.seq?, &observations)
                            });
                        match row {
                            Some(row) => positions.extend(row.into_iter().map(Some)),
                            None => {
                                positions.resize(positions.len() + observations.len(), None);
                            }
                        }
                        for observation in observations {
                            collector
                                .push(observation)
                                .map_err(|error| map_canonical_error(error.into()))?;
                        }
                    }
                    Err((code, bound)) => quarantined.push(record.unit(code, bound)),
                }
            }
            (
                collector.finish(),
                AcquisitionProgress::OpenCodeSessionMessages {
                    message_max_time_updated: high_water,
                    window_complete,
                },
            )
        };

        // This window may have read the message and reported it.
        let read: std::collections::HashSet<_> = quarantined
            .iter()
            .map(|unit| (unit.native_id.clone(), unit.code))
            .collect();
        quarantined.extend(
            extraction
                .notices
                .into_iter()
                .filter(|notice| !read.contains(&(notice.message.clone(), notice.code)))
                .map(|notice| QuarantinedUnit {
                    session_id: notice.session,
                    native_id: notice.message,
                    source_sequence: notice.seq,
                    code: notice.code,
                    bound: None,
                }),
        );
        // A coherent selected snapshot is still not whole-database
        // replacement coverage, even without a lower bound.
        let more_sessions = accounting.take_more_sessions();
        let (mut accounting, skipped_contributions) =
            accounting.finish(AccountingCoverage::PartialSource);
        accounting.tool_table = crate::tool_operation::count(ClientId::OpenCode, &observations);
        Ok(AcquisitionBatch {
            observations,
            progress,
            quarantined,
            bounded,
            skipped_contributions,
            message_overlap_from,
            // Rows come in the order they were last written.
            row_times: None,
            more_sessions,
            // OpenCode reads bounded windows; its bounds stay at the floor.
            source_scale: SourceScale::FLOOR,
            transcript_positions: order.map_or(TranscriptPositions::Unknown, |_| {
                TranscriptPositions::Rows { positions, unfound }
            }),
            accounting,
        })
    }
}

/// Quarantine code of messages in one timestamp whose sessions no longer fit
/// [`MAX_ATTESTED_SESSIONS`].
#[cfg(feature = "opencode-sqlite")]
const SESSION_CAPACITY_EXCEEDED: &str = "session_capacity_exceeded";

/// Children of an OpenCode row that carry replaced values.
#[cfg(feature = "opencode-sqlite")]
fn replaced_children(
    seq: u64,
    observations: &[CanonicalObservationV2],
) -> std::collections::BTreeSet<u32> {
    observations
        .iter()
        .filter(|observation| !bounded_records(seq, std::slice::from_ref(observation)).is_empty())
        .map(|observation| observation.identity_basis().child_ordinal())
        .collect()
}

/// Tool usage and request-input contributions of one unit of a source
/// projected as a whole, after every unit was counted and projection passed.
/// Each of the unit's tool calls counts under its own name. The unit's
/// request strings span all of its calls, so they count once, with its first
/// call. A unit with replaced values is not counted.
pub(crate) fn account_activity(
    accounting: &mut AccountingBuilder,
    replaced: bool,
    session: Option<&str>,
    kind: RecordKind,
    tool_names: &[Option<&str>],
    timestamp: Option<&str>,
    texts: &[String],
) -> Result<(), AcquisitionError> {
    if replaced {
        return Ok(());
    }
    for (index, &tool_name) in tool_names.iter().enumerate() {
        accounting.tool_usage(session, kind, tool_name, timestamp)?;
        let texts = if index == 0 { texts } else { &[] };
        accounting.contribute(
            session,
            kind,
            tool_name,
            None,
            texts.iter().map(String::as_str),
        )?;
    }
    Ok(())
}

/// The calls a native unit requests: one per named or unnamed call of a
/// tool-call unit, none for any other unit.
fn unit_tool_calls(kind: RecordKind, tool_names: &[Option<&str>]) -> u64 {
    if kind == RecordKind::ToolCall {
        tool_names.len() as u64
    } else {
        0
    }
}

/// The calls a unit classified once per call it holds requests.
#[cfg(feature = "opencode-sqlite")]
fn kind_tool_calls(kinds: &[RecordKind]) -> u64 {
    kinds
        .iter()
        .filter(|kind| **kind == RecordKind::ToolCall)
        .count() as u64
}

/// Records excluded from evaluation, by source sequence, with the quarantine
/// code and bound reported for each.
type Excluded = std::collections::BTreeMap<u64, (&'static str, Option<CanonicalBoundContext>)>;

/// The accounting facts of one native record. `native_id` is only built for
/// a quarantined record.
struct NativeUnit<'a, F> {
    session_id: Option<&'a str>,
    native_id: F,
    source_sequence: u64,
    kind: RecordKind,
    tool_names: Vec<Option<&'a str>>,
    timestamp: Option<&'a str>,
    texts: &'a [String],
    /// Projection replaced some of the record's values.
    replaced: bool,
}

/// Accounts one native record after it was counted and projected. A record
/// already excluded is quarantined by itself and the source keeps reading. A
/// record with replaced values contributes nothing. What accounting cannot read
/// of a record never excludes it, except in a hook journal
/// ([`AccountingBuilder::for_hook_journal`]). Returns whether the record was
/// accounted.
fn account_unit<F: FnOnce() -> String>(
    accounting: &mut AccountingBuilder,
    excluded: &mut Excluded,
    quarantined: &mut Vec<QuarantinedUnit>,
    unit: NativeUnit<'_, F>,
) -> Result<bool, AcquisitionError> {
    let sequence = unit.source_sequence;
    let required = accounting.requires_facts() && unit.kind == RecordKind::ToolCall;
    if required
        && !excluded.contains_key(&sequence)
        && !contributions::all_countable(&unit.tool_names, unit.texts)?
    {
        excluded.insert(
            sequence,
            (AcquisitionError::InvalidContribution.code(), None),
        );
    }
    if let Some(&(code, bound)) = excluded.get(&sequence) {
        quarantined.push(QuarantinedUnit {
            session_id: unit.session_id.map(str::to_owned),
            native_id: (unit.native_id)(),
            source_sequence: sequence,
            code,
            bound,
        });
        return Ok(false);
    }
    account_activity(
        accounting,
        unit.replaced,
        unit.session_id,
        unit.kind,
        &unit.tool_names,
        unit.timestamp,
        unit.texts,
    )?;
    if required && accounting.out_of_room() {
        return Err(AcquisitionError::ContributionCapacity);
    }
    Ok(true)
}

pub(crate) fn map_observation_error(
    error: telltale_schema::observation::ObservationError,
) -> AcquisitionError {
    match error.bound_context() {
        Some(context) => AcquisitionError::CanonicalBoundValidation { context },
        None => AcquisitionError::CanonicalValidation { code: error.code() },
    }
}

/// A source adapter's canonical mapping failure, shared by every adapter.
/// `detail` is static adapter text for local debugging. Acquisition forwards
/// the code and the bound coordinates alone.
#[derive(Clone)]
pub(crate) enum CanonicalError {
    Mapping {
        code: &'static str,
        detail: &'static str,
    },
    Observation(telltale_schema::observation::ObservationError),
}

/// A mapping failure with its stable code.
pub(crate) fn mapping(code: &'static str, detail: &'static str) -> CanonicalError {
    CanonicalError::Mapping { code, detail }
}

impl CanonicalError {
    #[cfg(any(test, feature = "opencode-sqlite"))]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Mapping { code, .. } => code,
            Self::Observation(error) => error.code(),
        }
    }

    /// Whether a value exceeded a canonical bound, so the adapter may replace
    /// it and build again.
    pub(crate) fn is_value_bound(&self) -> bool {
        self.value_bound().is_some()
    }

    /// The value-bound failure, as [`crate::tool_operation::build_fitted`]
    /// reads it.
    pub(crate) fn value_bound(&self) -> Option<crate::tool_operation::ValueBound> {
        match self {
            Self::Observation(error) => crate::tool_operation::ValueBound::of(error),
            Self::Mapping { .. } => None,
        }
    }
}

impl fmt::Debug for CanonicalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping { code, detail } => formatter
                .debug_struct("CanonicalError::Mapping")
                .field("code", code)
                .field("detail", detail)
                .finish(),
            Self::Observation(error) => formatter
                .debug_struct("CanonicalError::Observation")
                .field("code", &error.code())
                .field("bound_context", &error.bound_context())
                .finish(),
        }
    }
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping { code, detail } => {
                write!(formatter, "canonical mapping failed ({code}): {detail}")
            }
            Self::Observation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for CanonicalError {}

impl From<telltale_schema::observation::ObservationError> for CanonicalError {
    fn from(error: telltale_schema::observation::ObservationError) -> Self {
        Self::Observation(error)
    }
}

fn map_canonical_error(error: CanonicalError) -> AcquisitionError {
    match error {
        CanonicalError::Mapping { code, .. } => AcquisitionError::CanonicalMapping { code },
        CanonicalError::Observation(error) => map_observation_error(error),
    }
}

#[cfg(test)]
mod tests;
