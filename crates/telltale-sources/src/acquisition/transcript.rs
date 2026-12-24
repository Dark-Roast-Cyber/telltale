//! Ordered transcript reads for on-demand inspection: one source's canonical
//! observations in store order, each at a position that stays the same while
//! the store only grows. Harness knowledge stays in the source modules; this
//! is the one place that dispatches to them.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "opencode-sqlite")]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use telltale_schema::clients::ClientId;
use telltale_schema::observation::{
    CanonicalObservationV2, ContentPartKind, JsonValue, MessageObservation, MessageRole,
    ObservationBody,
};
use telltale_schema::source::Source;

use super::{
    AcquisitionError, AcquisitionOptions, AnchoredRead, QuarantinedUnit, SourceAccess,
    acquire_source_impl,
};
use crate::source_read::{BoundedReadError, PRODUCTION_SOURCE_BYTES};

/// The largest source byte bound a transcript read accepts: the production
/// scan bound, so a transcript reads every source a scan reads.
#[doc(hidden)]
pub const MAX_TRANSCRIPT_SOURCE_BYTES: usize = PRODUCTION_SOURCE_BYTES;

/// Controls for [`acquire_transcript`].
#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct TranscriptReadOptions<'a> {
    /// The approved discovery root: the store is opened under its trust
    /// anchors, as bounded discovery does. With `None`, `source.path` must be
    /// already resolved, and it is walked strictly from the filesystem root.
    pub root: Option<&'a telltale_discover::discovery::DiscoveryRoot>,
    /// Source bytes this read may load, `1..=MAX_TRANSCRIPT_SOURCE_BYTES`. A
    /// whole-source read over it fails as `source_limit_exceeded`; a windowed
    /// read stops after the row that reaches it.
    pub max_source_bytes: usize,
    /// The terminal session to read, required by stores read per session.
    pub session_id: Option<&'a str>,
    /// A windowed read starts at the store row that holds this position.
    /// Whole-source reads return every position.
    pub from_position: Option<u64>,
}

/// One observation at its transcript position.
#[derive(Debug)]
#[doc(hidden)]
pub struct TranscriptEntry {
    /// Increases in store order and is stable while the store only grows; not
    /// dense.
    pub position: u64,
    pub observation: CanonicalObservationV2,
    /// The harness stored tool or command output as this user message.
    pub harness_output: bool,
    /// The harness wrote this user message.
    pub injected: Option<InjectedText>,
}

/// How a user-role message is known to be the harness's own text and not the
/// user's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum InjectedText {
    /// The harness marked the record in a field of its own.
    Marked,
    /// The record has no such field, and all its text has a form the harness
    /// writes. A user can type the same text.
    TextForm,
}

/// The injected messages of one read by their record's `source_sequence`.
pub(super) type InjectedTexts = BTreeMap<u64, InjectedText>;

/// Whether `text`, apart from whitespace around it, starts with `start` and
/// ends with `end`, in any ASCII case.
pub(crate) fn wrapped(text: &str, start: &str, end: &str) -> bool {
    let text = text.trim().as_bytes();
    text.len() >= start.len() + end.len()
        && text[..start.len()].eq_ignore_ascii_case(start.as_bytes())
        && text[text.len() - end.len()..].eq_ignore_ascii_case(end.as_bytes())
}

/// Whether `content` is text parts alone, at least one, and each matches.
pub(crate) fn holds_all_text(
    content: &[serde_json::Value],
    matches: impl Fn(&str) -> bool,
) -> bool {
    !content.is_empty()
        && content.iter().all(|part| {
            matches!(
                part.get("type").and_then(serde_json::Value::as_str),
                Some("text" | "input_text")
            ) && part
                .get("text")
                .and_then(serde_json::Value::as_str)
                .is_some_and(&matches)
        })
}

/// The entries of one transcript read.
#[derive(Debug)]
#[doc(hidden)]
pub struct TranscriptBatch {
    pub entries: Vec<TranscriptEntry>,
    /// Native units from which the adapter excluded evidence.
    pub quarantined: Vec<QuarantinedUnit>,
    /// Store rows after this batch were not read: the next read continues
    /// with this as [`TranscriptReadOptions::from_position`]. Always `None`
    /// for a whole-source read.
    pub continue_from: Option<u64>,
    /// Store bytes a windowed read loaded; 0 for a whole-source read, which
    /// [`TranscriptReadOptions::max_source_bytes`] bounds as a whole.
    pub bytes_read: usize,
}

/// Where each observation of an acquisition stands in its session's transcript:
/// the position [`acquire_transcript`] gives it, which a scan links actions by.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[doc(hidden)]
pub enum TranscriptPositions {
    /// Not asked for, or a hook journal, which is no transcript.
    #[default]
    Unknown,
    /// A source read whole: the observation's index.
    Index,
    /// Store rows: one position per observation, `None` where the read does
    /// not prove the order of its session or cannot number its whole row, and
    /// none for a store that has no order. `unfound` names the sessions whose
    /// order is proved but whose transcript read does not reach them.
    Rows {
        positions: Vec<Option<u64>>,
        unfound: BTreeSet<String>,
    },
}

impl TranscriptPositions {
    /// The position of the acquisition's observation at `index`.
    pub fn get(&self, index: usize) -> Option<u64> {
        match self {
            Self::Unknown => None,
            Self::Index => Some(index as u64),
            Self::Rows { positions, .. } => positions.get(index).copied().flatten(),
        }
    }

    /// Whether the transcript read reaches the session of `observation`. A
    /// position it does not reach still counts wherever positions are
    /// counted, so that no other one changes by it, but is never shown.
    pub fn reaches(&self, observation: &CanonicalObservationV2) -> bool {
        match self {
            Self::Rows { unfound, .. } => observation
                .session_id()
                .is_none_or(|session| !unfound.contains(session.value())),
            _ => true,
        }
    }
}

/// Stored rows one scan may look at to prove the order of its sessions.
/// Clones share what is left, so a scan that reads its source again, as it
/// does with a smaller window, gets no new allowance.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct TranscriptOrderBudget(Arc<AtomicU32>);

impl TranscriptOrderBudget {
    pub fn new(rows: u32) -> Self {
        Self(Arc::new(AtomicU32::new(rows)))
    }

    pub fn left(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn spend(&self, rows: u32) {
        self.0
            .store(self.left().saturating_sub(rows), Ordering::Relaxed);
    }
}

impl Default for TranscriptOrderBudget {
    fn default() -> Self {
        Self::new(500_000)
    }
}

fn injected_text(
    injected: &InjectedTexts,
    observation: &CanonicalObservationV2,
) -> Option<InjectedText> {
    injected
        .get(&observation.source().source_sequence()?)
        .copied()
}

/// The text a transcript shows for a message: its text parts joined by
/// newlines, or its string content when it has no parts. Tool use, tool
/// result, reasoning, image and other parts never enter it.
#[doc(hidden)]
pub fn message_text(message: &MessageObservation) -> String {
    if message.content_parts().is_empty() {
        return match message.content() {
            Some(JsonValue::String(text)) => text.clone(),
            _ => String::new(),
        };
    }
    message
        .content_parts()
        .iter()
        .filter(|part| part.kind() == ContentPartKind::Text)
        .filter_map(|part| match part.value() {
            JsonValue::String(text) if !text.is_empty() => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether a projected user message holds harness output in one of
/// `elements` (tag names a harness wraps stored output in) rather than only a
/// prompt. `text` is the message text a transcript shows (text parts joined
/// by newlines). The rule is applied to it and to the text parts joined with
/// nothing between them, so a tag split across parts still counts. Without
/// case, the text is output when a line opens (after leading whitespace,
/// marks and punctuation: anything before its first letter, digit or `<`)
/// with an opening tag of one of `elements`, or when an opening tag anywhere
/// has that element's closing tag after it. A record mixing a prompt with
/// output is output, shown only when results are asked for; a prompt that
/// names a tag inside a sentence stays a prompt.
///
/// This recognizes what a harness writes. Text shaped to pass as a prompt (a
/// tag name broken by other characters, an unclosed tag after words on its
/// line) is a user message, redacted like any other. Which elements a harness
/// writes is its source module's knowledge.
pub(crate) fn user_message_holds_element(
    observation: &CanonicalObservationV2,
    text: &str,
    elements: &[&str],
) -> bool {
    let ObservationBody::Message(message) = observation.body() else {
        return false;
    };
    if message.role() != Some(MessageRole::User) {
        return false;
    }
    let unseparated: String = message
        .content_parts()
        .iter()
        .filter(|part| part.kind() == ContentPartKind::Text)
        .filter_map(|part| match part.value() {
            JsonValue::String(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    holds_element(text, elements) || holds_element(&unseparated, elements)
}

fn holds_element(text: &str, elements: &[&str]) -> bool {
    let text = text.to_ascii_lowercase();
    elements.iter().any(|element| {
        let open = format!("<{element}");
        let close = format!("</{element}>");
        let is_open_tag = |after: &str| {
            after.is_empty()
                || after.starts_with(|next: char| matches!(next, '>' | '/') || next.is_whitespace())
        };
        text.split(['\n', '\r']).any(|line| {
            line.trim_start_matches(|lead: char| !lead.is_alphanumeric() && lead != '<')
                .strip_prefix(&open)
                .is_some_and(is_open_tag)
        }) || text.match_indices(&open).any(|(at, _)| {
            let after = &text[at + open.len()..];
            is_open_tag(after) && after.contains(&close)
        })
    })
}

/// Rows of one store window and the stored bytes it may load.
#[cfg(feature = "opencode-sqlite")]
const STORE_WINDOW_ROWS: usize = 256;
#[cfg(feature = "opencode-sqlite")]
const STORE_WINDOW_BYTES: usize = 32 * 1024 * 1024;
/// A store position is `seq << 20 | the observation's place in its row`.
const POSITION_ROW_SHIFT: u32 = 20;

/// Read one source's transcript with production semantics, opened without
/// following a link. JSONL and log sources are read whole; their position is
/// the observation's index. The OpenCode and OpenClaw stores are read one
/// session at a time in `seq` order, in windows. Hook journals are not
/// transcripts (`unsupported_source_identity`).
#[doc(hidden)]
pub fn acquire_transcript(
    source: &Source,
    options: AcquisitionOptions,
    read: TranscriptReadOptions<'_>,
) -> Result<TranscriptBatch, AcquisitionError> {
    if read.max_source_bytes == 0 || read.max_source_bytes > MAX_TRANSCRIPT_SOURCE_BYTES {
        return Err(AcquisitionError::BoundedSourceRead(
            BoundedReadError::LimitExceeded,
        ));
    }
    if matches!(
        (source.client, source.source_id.as_str()),
        (ClientId::OpenCode, "opencode.sqlite") | (ClientId::OpenClaw, "openclaw.sqlite")
    ) {
        return store_transcript(source, options, read);
    }
    let mut injected = InjectedTexts::new();
    let batch = acquire_source_impl(
        source,
        options.with_transcript_positions(&TranscriptOrderBudget::default()),
        SourceAccess::Anchored(AnchoredRead {
            root: read.root,
            max_bytes: read.max_source_bytes,
        }),
        Some(&mut injected),
    )?;
    let positions = batch.transcript_positions;
    let entries = batch
        .observations
        .into_iter()
        .enumerate()
        .map(|(index, observation)| {
            Ok(TranscriptEntry {
                position: positions
                    .get(index)
                    .ok_or(AcquisitionError::TranscriptOrderUnavailable)?,
                harness_output: match observation.body() {
                    ObservationBody::Message(message) => {
                        let text = message_text(message);
                        match source.client {
                            ClientId::Claude => {
                                crate::sources::claude::canonical::is_harness_output_message(
                                    &observation,
                                    &text,
                                )
                            }
                            ClientId::Codex => {
                                crate::sources::codex::canonical::is_harness_output_message(
                                    &observation,
                                    &text,
                                )
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                },
                injected: injected_text(&injected, &observation),
                observation,
            })
        })
        .collect::<Result<_, AcquisitionError>>()?;
    Ok(TranscriptBatch {
        entries,
        quarantined: batch.quarantined,
        continue_from: None,
        bytes_read: 0,
    })
}

#[cfg(not(feature = "opencode-sqlite"))]
fn store_transcript(
    source: &Source,
    _: AcquisitionOptions,
    _: TranscriptReadOptions<'_>,
) -> Result<TranscriptBatch, AcquisitionError> {
    if source.kind != telltale_schema::clients::SourceKind::Sqlite {
        return Err(AcquisitionError::SourceKindMismatch);
    }
    Err(AcquisitionError::CapabilityNotCompiled)
}

/// A store read per session, in windows. Positions are `seq`-based, so a
/// session's rows must each hold a distinct integer `seq`; otherwise the read
/// fails as `transcript_order_unavailable`. A store without the OpenCode v2
/// tables fails as `unsupported_source_schema`, or as `retired_source_format`
/// when it is OpenCode's older `message`/`part` store.
#[cfg(feature = "opencode-sqlite")]
fn store_transcript(
    source: &Source,
    options: AcquisitionOptions,
    read: TranscriptReadOptions<'_>,
) -> Result<TranscriptBatch, AcquisitionError> {
    if source.kind != telltale_schema::clients::SourceKind::Sqlite {
        return Err(AcquisitionError::SourceKindMismatch);
    }
    let session = read
        .session_id
        .ok_or(AcquisitionError::TranscriptSessionRequired)?;
    let resolved;
    let source = match read.root {
        Some(root) => {
            resolved = Source {
                path: store_path_under_root(root, &source.path)?,
                ..source.clone()
            };
            &resolved
        }
        None => source,
    };
    let from_seq = read
        .from_position
        .map_or(0, |position| position >> POSITION_ROW_SHIFT);
    let (entries, quarantined, more, bytes_read) = if source.client == ClientId::OpenClaw {
        openclaw_rows(source, options, session, from_seq, read.max_source_bytes)?
    } else {
        opencode_rows(source, options, session, from_seq, read.max_source_bytes)?
    };
    // `seq` is distinct per row, so the next window starts after the last
    // row read.
    let continue_from = match more {
        None => None,
        Some(Some(last)) => Some(
            last.checked_add(1)
                .and_then(|seq| store_position(seq, 0))
                .ok_or(AcquisitionError::TranscriptOrderUnavailable)?,
        ),
        // The first row does not fit the read's byte budget.
        Some(None) => {
            return Err(AcquisitionError::BoundedSourceRead(
                BoundedReadError::LimitExceeded,
            ));
        }
    };
    Ok(TranscriptBatch {
        entries,
        quarantined,
        continue_from,
        bytes_read,
    })
}

/// One window's entries, its quarantined units, `Some(last seq read)` when
/// rows follow it, and the bytes it loaded.
#[cfg(feature = "opencode-sqlite")]
type StoreWindow = (
    Vec<TranscriptEntry>,
    Vec<QuarantinedUnit>,
    Option<Option<u64>>,
    usize,
);

/// Positions of one OpenCode row's observations, or none when any of them has
/// no position: the reader refuses such a row whole. Stages of one tool keep
/// their slots as the row is updated in place: a position is
/// `seq << 20 | content index << 4 | stage slot`.
#[cfg(feature = "opencode-sqlite")]
pub(super) fn opencode_row_positions(
    seq: u64,
    observations: &[CanonicalObservationV2],
) -> Option<Vec<u64>> {
    let mut previous_child = None;
    let mut slot = 0u64;
    observations
        .iter()
        .map(|observation| {
            let child = observation.identity_basis().child_ordinal();
            if previous_child == Some(child) {
                slot += 1;
            } else {
                previous_child = Some(child);
                slot = 0;
            }
            (child < 1 << 16 && slot < 1 << 4)
                .then(|| store_position(seq, u64::from(child) << 4 | slot))
                .flatten()
        })
        .collect()
}

#[cfg(feature = "opencode-sqlite")]
fn opencode_rows(
    source: &Source,
    options: AcquisitionOptions,
    session: &str,
    from_seq: u64,
    read_bytes: usize,
) -> Result<StoreWindow, AcquisitionError> {
    use crate::sources::opencode::session_message::{SessionTranscript, read_session_transcript};
    use crate::sources::opencode::session_message_canonical::{
        RowProjection, SessionMessageProjector,
    };

    let rows = match read_session_transcript(
        &source.path,
        session,
        from_seq,
        STORE_WINDOW_ROWS,
        read_bytes,
        STORE_WINDOW_BYTES,
    )
    .map_err(super::map_store_read)?
    {
        SessionTranscript::Rows(rows) => rows,
        SessionTranscript::Unordered => {
            return Err(AcquisitionError::TranscriptOrderUnavailable);
        }
    };

    let mut projector = SessionMessageProjector::new(&options.observed_at);
    let mut entries = Vec::new();
    let mut quarantined = Vec::new();
    for record in &rows.records {
        let unit = |code, bound| QuarantinedUnit {
            session_id: record.session_id.clone(),
            native_id: record.source_id.clone().unwrap_or_default(),
            source_sequence: record.seq,
            code,
            bound,
        };
        match projector.row(record).map_err(super::map_canonical_error)? {
            RowProjection::Mapped(observations) => {
                let positions = opencode_row_positions(record.seq, &observations)
                    .ok_or(AcquisitionError::TranscriptOrderUnavailable)?;
                entries.extend(store_entries(
                    positions,
                    observations,
                    &InjectedTexts::new(),
                ));
                quarantined.extend(record.contained.map(|code| unit(code, None)));
            }
            RowProjection::Quarantined(code, bound) => quarantined.push(unit(code, bound)),
            RowProjection::OversizedCell => quarantined.push(unit("oversized_native_cell", None)),
        }
    }
    let more = rows.more.then(|| rows.records.last().map(|last| last.seq));
    Ok((entries, quarantined, more, rows.bytes))
}

#[cfg(feature = "opencode-sqlite")]
fn store_entries(
    positions: Vec<u64>,
    observations: Vec<CanonicalObservationV2>,
    injected: &InjectedTexts,
) -> impl Iterator<Item = TranscriptEntry> {
    positions
        .into_iter()
        .zip(observations)
        .map(|(position, observation)| TranscriptEntry {
            position,
            injected: injected_text(injected, &observation),
            observation,
            harness_output: false,
        })
}

/// Positions of OpenClaw observations, whose rows hold Pi entries and are
/// never updated: `seq << 20 | the observation's index among its row's`.
/// `seq` gives the stored `seq` of the row with a `source_sequence`. A row that
/// is not read (oversized, or a frame that is not decoded) is a quarantined
/// unit that keeps its `seq`, so it shifts no other row's positions.
pub(super) fn openclaw_positions(
    observations: &[CanonicalObservationV2],
    seq: impl Fn(u64) -> Option<u64>,
) -> Vec<Option<u64>> {
    let mut previous: Option<(u64, u64)> = None;
    observations
        .iter()
        .map(|observation| {
            let row = observation.source().source_sequence()?;
            let index = match previous {
                Some((last, index)) if last == row => index + 1,
                _ => 0,
            };
            previous = Some((row, index));
            store_position(seq(row)?, index)
        })
        .collect()
}

#[cfg(feature = "opencode-sqlite")]
fn openclaw_rows(
    source: &Source,
    options: AcquisitionOptions,
    session: &str,
    from_seq: u64,
    read_bytes: usize,
) -> Result<StoreWindow, AcquisitionError> {
    use crate::sources::openclaw::sqlite::{ADAPTER, SessionTranscript, read_session_transcript};
    use crate::sources::pi::canonical::{PiCanonicalOptions, project_pi_native_records};
    use telltale_schema::observation::SourceScale;

    let window = match read_session_transcript(
        source,
        session,
        from_seq,
        STORE_WINDOW_ROWS,
        read_bytes,
        STORE_WINDOW_BYTES,
    )
    .map_err(super::map_store_read)?
    {
        SessionTranscript::Rows(window) => window,
        SessionTranscript::Unordered => {
            return Err(AcquisitionError::TranscriptOrderUnavailable);
        }
    };
    let mut records = Vec::new();
    let mut quarantined = Vec::new();
    for row in &window.rows {
        match &row.entry {
            Ok(record) => {
                // Ownership and attestation fail the read, as they fail a scan.
                record.attestation.as_ref().map_err(|error| *error)?;
                records.push(record.clone());
            }
            Err(code) => quarantined.push(QuarantinedUnit {
                session_id: window.session_id.clone(),
                native_id: String::new(),
                source_sequence: row.seq,
                code,
                bound: None,
            }),
        }
    }
    let mut canonical = PiCanonicalOptions::new(options.observed_at).with_adapter(ADAPTER);
    canonical.retained_limit = SourceScale::for_source_bytes(window.bytes)
        .apply(telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES);
    let projection =
        project_pi_native_records(&records, &canonical).map_err(super::map_canonical_error)?;
    for unit in projection.quarantined {
        let native_id = records
            .iter()
            .find(|record| record.source_sequence == unit.source_sequence)
            .and_then(|record| record.native_id.clone())
            .unwrap_or_default();
        quarantined.push(QuarantinedUnit {
            session_id: window.session_id.clone(),
            native_id,
            source_sequence: unit.source_sequence,
            code: unit.code,
            bound: unit.bound,
        });
    }
    for record in &records {
        // One unit per entry: an entry left out is listed already.
        let listed = quarantined
            .iter()
            .any(|unit| unit.source_sequence == record.source_sequence);
        quarantined.extend(
            record
                .contained
                .filter(|_| !listed)
                .map(|code| QuarantinedUnit {
                    session_id: record.session_id.clone(),
                    native_id: record.native_id.clone().unwrap_or_default(),
                    source_sequence: record.source_sequence,
                    code,
                    bound: None,
                }),
        );
    }
    // This read numbers each entry by its own `seq`.
    let positions = openclaw_positions(&projection.observations, Some)
        .into_iter()
        .collect::<Option<_>>()
        .ok_or(AcquisitionError::TranscriptOrderUnavailable)?;
    let injected = records
        .iter()
        .filter_map(|record| Some((record.source_sequence, record.injected?)))
        .collect();
    let entries = store_entries(positions, projection.observations, &injected).collect();
    let more = window.more.then(|| window.rows.last().map(|last| last.seq));
    Ok((entries, quarantined, more, window.bytes))
}

fn store_position(seq: u64, within_row: u64) -> Option<u64> {
    (seq < 1 << (64 - POSITION_ROW_SHIFT) && within_row < 1 << POSITION_ROW_SHIFT)
        .then_some(seq << POSITION_ROW_SHIFT | within_row)
}

/// The store and its journal sidecars, checked under the root's trust anchors
/// before SQLite opens them by name, and the path to open
/// ([`path_to_open`]).
#[cfg(feature = "opencode-sqlite")]
fn store_path_under_root(
    root: &telltale_discover::discovery::DiscoveryRoot,
    path: &Path,
) -> Result<std::path::PathBuf, AcquisitionError> {
    use telltale_discover::discovery::{BoundedDiscoveryError, check_sqlite_store};
    let reason = match check_sqlite_store(root, path) {
        Ok(true) => return path_to_open(root, path),
        Ok(false) => BoundedReadError::Missing,
        Err(BoundedDiscoveryError::SymlinkRoot | BoundedDiscoveryError::Traversal) => {
            BoundedReadError::NonRegularSource
        }
        Err(BoundedDiscoveryError::PermissionDenied) => BoundedReadError::PermissionDenied,
        Err(BoundedDiscoveryError::LimitExceeded) => BoundedReadError::LimitExceeded,
        Err(BoundedDiscoveryError::InvalidLimit) => BoundedReadError::Unreadable,
    };
    Err(AcquisitionError::BoundedSourceRead(reason))
}

/// The path SQLite opens, without following a link in any component. Only
/// the root is resolved, so aliases at or above it (such as macOS `/var`)
/// are accepted; the part below it is kept as spelled, so a link that
/// appears there after the check is refused at the open. A path that does
/// not lie under the root is opened as given, resolving nothing.
#[cfg(feature = "opencode-sqlite")]
fn path_to_open(
    root: &telltale_discover::discovery::DiscoveryRoot,
    path: &Path,
) -> Result<std::path::PathBuf, AcquisitionError> {
    // A profile's anchor is its home; its stores are opened as given.
    let root = match root {
        telltale_discover::discovery::DiscoveryRoot::Directory(root) => root.as_path(),
        _ => return Ok(path.to_path_buf()),
    };
    let Ok(below) = path.strip_prefix(root) else {
        return Ok(path.to_path_buf());
    };
    if !below
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return Err(AcquisitionError::BoundedSourceRead(
            BoundedReadError::NonRegularSource,
        ));
    }
    let root = root
        .canonicalize()
        .map_err(|error| AcquisitionError::BoundedSourceRead(BoundedReadError::from_io(error)))?;
    Ok(root.join(below))
}

#[cfg(all(test, unix, feature = "opencode-sqlite"))]
mod tests;
