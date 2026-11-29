//! Ordered transcript reads for on-demand inspection: one source's canonical
//! observations in store order, each at a position that stays the same while
//! the store only grows. Harness knowledge stays in the source modules; this
//! is the one place that dispatches to them.

use std::path::Path;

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
    pub root: Option<&'a Path>,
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
}

/// The entries of one transcript read.
#[derive(Debug)]
#[doc(hidden)]
pub struct TranscriptBatch {
    pub entries: Vec<TranscriptEntry>,
    /// Native units left out because their own values exceed a bound.
    pub quarantined: Vec<QuarantinedUnit>,
    /// Store rows after this batch were not read: the next read continues
    /// with this as [`TranscriptReadOptions::from_position`]. Always `None`
    /// for a whole-source read.
    pub continue_from: Option<u64>,
    /// Store bytes a windowed read loaded; 0 for a whole-source read, which
    /// [`TranscriptReadOptions::max_source_bytes`] bounds as a whole.
    pub bytes_read: usize,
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
#[cfg(feature = "opencode-sqlite")]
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
    let batch = acquire_source_impl(
        source,
        options,
        SourceAccess::Anchored(AnchoredRead {
            root: read.root,
            max_bytes: read.max_source_bytes,
        }),
    )?;
    let entries = batch
        .observations
        .into_iter()
        .enumerate()
        .map(|(index, observation)| TranscriptEntry {
            position: index as u64,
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
            observation,
        })
        .collect();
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
/// session's rows must each hold a distinct integer `seq`; otherwise, and for
/// the legacy OpenCode schema, which orders nothing per session, the read
/// fails as `transcript_order_unavailable`.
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

#[cfg(feature = "opencode-sqlite")]
fn store_read_error(error: crate::source_read::SourceReadError) -> AcquisitionError {
    match error {
        crate::source_read::SourceReadError::Bounded(reason) => {
            AcquisitionError::BoundedSourceRead(reason)
        }
        crate::source_read::SourceReadError::UnsupportedSchema => {
            AcquisitionError::UnsupportedSourceSchema
        }
        _ => AcquisitionError::SourceRead,
    }
}

/// Stages of one OpenCode tool keep their slots as the row is updated in
/// place: a position is `seq << 20 | content index << 4 | stage slot`.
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
    .map_err(store_read_error)?
    {
        SessionTranscript::Rows(rows) => rows,
        SessionTranscript::Legacy | SessionTranscript::Unordered => {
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
                let mut previous_child = None;
                let mut slot = 0u64;
                for observation in observations {
                    let child = observation.identity_basis().child_ordinal();
                    if previous_child == Some(child) {
                        slot += 1;
                    } else {
                        previous_child = Some(child);
                        slot = 0;
                    }
                    let position = (child < 1 << 16 && slot < 1 << 4)
                        .then(|| store_position(record.seq, u64::from(child) << 4 | slot))
                        .flatten()
                        .ok_or(AcquisitionError::TranscriptOrderUnavailable)?;
                    entries.push(TranscriptEntry {
                        position,
                        observation,
                        harness_output: false,
                    });
                }
            }
            RowProjection::Quarantined(error) => {
                quarantined.push(unit(error.code(), error.bound_context()));
            }
            RowProjection::OversizedCell => quarantined.push(unit("oversized_native_cell", None)),
        }
    }
    let more = rows.more.then(|| rows.records.last().map(|last| last.seq));
    Ok((entries, quarantined, more, rows.bytes))
}

/// OpenClaw rows hold Pi entries and are never updated: a position is
/// `seq << 20 | the observation's index among its row's`. A compressed or
/// oversized row is a quarantined unit that keeps its `seq`, so it shifts no
/// other row's positions.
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

    let window = match read_session_transcript(
        source,
        session,
        from_seq,
        STORE_WINDOW_ROWS,
        read_bytes,
        STORE_WINDOW_BYTES,
    )
    .map_err(store_read_error)?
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
    let projection = project_pi_native_records(
        &records,
        &PiCanonicalOptions::new(options.observed_at)
            .with_adapter(ADAPTER)
            .with_scale(telltale_schema::observation::SourceScale::for_source_bytes(
                window.bytes,
            )),
    )
    .map_err(super::map_pi_error)?;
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
    let mut entries = Vec::with_capacity(projection.observations.len());
    let mut previous: Option<(u64, u64)> = None;
    for observation in projection.observations {
        let seq = observation
            .source()
            .source_sequence()
            .ok_or(AcquisitionError::TranscriptOrderUnavailable)?;
        let index = match previous {
            Some((row, index)) if row == seq => index + 1,
            _ => 0,
        };
        previous = Some((seq, index));
        entries.push(TranscriptEntry {
            position: store_position(seq, index)
                .ok_or(AcquisitionError::TranscriptOrderUnavailable)?,
            observation,
            harness_output: false,
        });
    }
    let more = window.more.then(|| window.rows.last().map(|last| last.seq));
    Ok((entries, quarantined, more, window.bytes))
}

#[cfg(feature = "opencode-sqlite")]
fn store_position(seq: u64, within_row: u64) -> Option<u64> {
    (seq < 1 << (64 - POSITION_ROW_SHIFT) && within_row < 1 << POSITION_ROW_SHIFT)
        .then_some(seq << POSITION_ROW_SHIFT | within_row)
}

/// The store and its journal sidecars, checked under the root's trust anchors
/// before SQLite opens them by name, and the path to open
/// ([`path_to_open`]).
#[cfg(feature = "opencode-sqlite")]
fn store_path_under_root(root: &Path, path: &Path) -> Result<std::path::PathBuf, AcquisitionError> {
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
fn path_to_open(root: &Path, path: &Path) -> Result<std::path::PathBuf, AcquisitionError> {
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
mod tests {
    use super::*;

    /// A tree with a directory link at the root (`alias` -> `real`) and one
    /// below it (`real/linked` -> `outside`).
    fn tree() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        std::fs::create_dir_all(real.join("agents")).unwrap();
        std::fs::create_dir_all(temp.path().join("outside")).unwrap();
        std::os::unix::fs::symlink(&real, temp.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("outside"), real.join("linked")).unwrap();
        let real = real.canonicalize().unwrap();
        (temp, real)
    }

    #[test]
    fn only_the_root_is_resolved_in_the_path_to_open() {
        let (temp, real) = tree();
        let root = temp.path().join("alias");
        assert_eq!(
            path_to_open(&root, &root.join("agents/store.sqlite")).unwrap(),
            real.join("agents/store.sqlite")
        );
        // A link below the root stays in the path, for SQLite to refuse.
        assert_eq!(
            path_to_open(&root, &root.join("linked/store.sqlite")).unwrap(),
            real.join("linked/store.sqlite")
        );
        assert_eq!(
            path_to_open(&root, &root.join("agents/../linked/store.sqlite")),
            Err(AcquisitionError::BoundedSourceRead(
                BoundedReadError::NonRegularSource
            ))
        );
        let elsewhere = temp.path().join("outside/store.sqlite");
        assert_eq!(path_to_open(&root, &elsewhere).unwrap(), elsewhere);
    }

    /// What the open sees if a directory below the root is replaced by a link
    /// after the check: the store behind the link is not read.
    #[test]
    fn a_link_below_the_root_at_open_time_is_refused() {
        let (temp, real) = tree();
        let store = temp.path().join("outside/openclaw-agent.sqlite");
        rusqlite::Connection::open(&store)
            .unwrap()
            .execute_batch(
                "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
                 event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB);",
            )
            .unwrap();
        let root = temp.path().join("alias");
        let opened = path_to_open(&root, &root.join("linked/openclaw-agent.sqlite")).unwrap();
        assert_eq!(opened, real.join("linked/openclaw-agent.sqlite"));
        let source = Source {
            client: ClientId::OpenClaw,
            kind: telltale_schema::clients::SourceKind::Sqlite,
            source_id: "openclaw.sqlite".to_owned(),
            path: opened,
        };
        assert_eq!(
            acquire_transcript(
                &source,
                AcquisitionOptions::new(
                    telltale_schema::observation::ObservedAt::new("2026-11-29T00:00:00Z").unwrap()
                ),
                TranscriptReadOptions {
                    root: None,
                    max_source_bytes: 1024,
                    session_id: Some("synthetic"),
                    from_position: None,
                },
            )
            .map(|_| ()),
            Err(AcquisitionError::SourceRead)
        );
    }
}
