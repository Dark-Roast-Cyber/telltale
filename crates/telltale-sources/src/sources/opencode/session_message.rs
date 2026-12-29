//! OpenCode v2 `session_v2`/`session_message` native interpretation.
//!
//! Field meanings follow OpenCode v2.0.27
//! (1f4d07a4a519185955ae8ab2ea3607805509e386): `packages/core/src/database/schema.gen.ts`,
//! `packages/schema/src/session-message.ts`, and `packages/core/src/session/projector.ts`.
//! A message row keeps `id` and `type` in columns and every other field in `data`;
//! `seq` orders a session and `time_updated` changes on every in-place update.
//! Newer releases keep an assistant message's content in `session_part` rows
//! instead, which [`super::session_part`] reads; everything after decoding is
//! the same for both shapes.

use std::cell::OnceCell;
use std::collections::hash_map::{Entry, HashMap};
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value};
use telltale_schema::event::{evidence_hash, terminal_session_id};
use telltale_schema::observation::{
    CanonicalBoundContext, CorrelationId, LOCAL_MAX_STRING_BYTES, MAX_CANONICAL_RETAINED_BYTES,
    ToolObservation,
};
use telltale_schema::record::RecordKind;

use super::bounds::bounds;
use super::native::{
    SQLITE_CELL_BYTES, SQLITE_ENVELOPE_BYTES, SqliteAdmission, part_read_error, source_time_field,
    sqlite_table_exists, stream_sqlite_rows,
};
use super::session_part::{
    self, EffectiveKeys, Late, LateMessage, OrphanedCall, PartOutline, PartReader, UNPLACED,
};
use crate::acquisition::containment::{
    INVALID_TOOL_INPUT, SESSION_MARKER_PREFIX, UNBOUNDED_VALUE, UNUSABLE_CONTENT,
    UNUSABLE_RECORD_ID, UNUSABLE_SESSION_ID, UNUSABLE_SESSION_METADATA, add_code, is_arguments,
    is_session_id, stated_session,
};
use crate::acquisition::{
    Containment, INVALID_NATIVE_ROW, NOT_SAMPLED, ORPHANED_PART, ORPHANED_PART_NOT_READ,
    QuarantinedUnit, SessionMetadata, SourceRead, TIMESTAMP_NOT_NAMED, TranscriptOrderBudget,
    UNTIMED_NATIVE_ROW, UNTIMED_NOT_NAMED, UNTIMED_NOT_READ, UNUSABLE_SEQUENCE,
};
use crate::source_read::{SourceReadError, collect_string_values, decode};
use crate::sources::sqlite_session::{
    compares_bytes, is_reported_as_stored, stored_session_id, unfound_by_hash,
};

const SESSION_MESSAGE_COLUMNS: &[&str] =
    &["id", "session_id", "type", "seq", "time_updated", "data"];
const SESSION_COLUMNS: &[&str] = &["id", "agent", "model"];

/// Only these columns are projected; credential, path, title, permission and
/// other session columns are never selected. A column that cannot be what
/// OpenCode writes there is null instead, so none over the admission cell limit
/// is loaded: a text column of another type or over its limit, and a `seq` that
/// is no integer.
fn keyed_row() -> String {
    format!(
        "select {}, {}, {}, case when typeof(seq) = 'integer' then seq end as seq, \
           case when octet_length(data) <= {SQLITE_CELL_BYTES} then data end as data, \
           octet_length(data) as __telltale_data_bytes, {} as __telltale_shape \
         from session_message where rowid = ?1",
        text_column("id", SQLITE_CELL_BYTES),
        text_column("session_id", LOCAL_MAX_STRING_BYTES),
        text_column("type", MAX_TYPE_BYTES),
        message_shape(),
    )
}

/// The agent and model of a session, or 0 for one that is not loaded: an agent
/// longer than any, and a model over the bytes this read has left for them.
fn session_row() -> String {
    format!(
        "select case when octet_length(agent) > {LOCAL_MAX_STRING_BYTES} then 0 else agent end \
             as agent, \
           case when octet_length(model) > ?2 then 0 else model end as model, {} as shape \
         from session_v2 where id = ?1 limit 1",
        shape(&["agent", "model"])
    )
}

/// Far above the length of any message type.
const MAX_TYPE_BYTES: usize = 64;

/// The text of a column, or null for a value it cannot be.
fn text_column(name: &str, limit: usize) -> String {
    format!(
        "case when typeof({name}) = 'text' and octet_length({name}) <= {limit} \
         then {name} end as {name}"
    )
}

/// The types and sizes of columns: enough to tell that a damaged row changed,
/// and nothing of what it holds.
fn shape(columns: &[&str]) -> String {
    let columns = columns
        .iter()
        .map(|column| format!("typeof({column}) || ifnull(octet_length({column}), 0)"));
    columns.collect::<Vec<_>>().join(" || ',' || ")
}

fn message_shape() -> String {
    format!(
        "{} || ',' || case when typeof(time_updated) = 'integer' then time_updated else '' end",
        shape(SESSION_MESSAGE_COLUMNS)
    )
}

/// Names what is damaged by its place and a hash of its [`shape`]. It never
/// holds a stored value.
fn place(name: &str, of: &str, shape: &str) -> String {
    let hash = evidence_hash(&format!("damaged-row:v1\0{of}\0{shape}"));
    format!("{name}-{}", &hash[..16])
}

fn row_place(rowid: i64, row: &Value) -> String {
    let shape = row["__telltale_shape"].as_str().unwrap_or_default();
    place(&format!("row-{rowid}"), "", shape)
}

/// Reads one message at a time by rowid, with its parts. Only keys are ever
/// ordered and limited: a page never sorts the payloads of rows it does not
/// return (on a large store without a `time_updated` index that would read the
/// whole table for every page), and no payload passes through an SQLite
/// sorter, which spills to a temporary file once it outgrows the page cache.
/// That file would copy source content to disk, and fails to open where SQLite
/// resolves no writable temporary directory (Windows without `TEMP` or `TMP`).
struct MessageReader<'conn> {
    row: rusqlite::Statement<'conn>,
    size: rusqlite::Statement<'conn>,
    session: rusqlite::Statement<'conn>,
    parts: Option<PartReader<'conn>>,
    /// Part entries outlined for the messages read so far.
    entries: usize,
    /// Stored bytes of reasoning looked at for those messages.
    reasoning: usize,
    /// What the rows of the sessions read so far say of their agent and model.
    /// Each is loaded once: many messages share one.
    sessions: HashMap<String, SessionMetadata>,
    /// Bytes of those rows this read may still load.
    session_bytes: usize,
    /// Sessions of which such a value was left out.
    unusable: Vec<Notice>,
    conn: &'conn Connection,
    /// Whether the store keeps every message id once, asked when a row's own
    /// id cannot be used.
    unique_ids: Option<bool>,
}

/// What reading a message takes, before any part payload is loaded.
struct Weight {
    /// Stored bytes of the message row.
    row: usize,
    /// Stored bytes of its parts.
    parts: usize,
    /// Its part entries fit what this read has left of `read_entries`. A
    /// message without parts has none, so it always fits: it cannot be read
    /// without them, and refusing it could end every read inside a timestamp.
    entries_fit: bool,
    /// Its reasoning, if it has any, fits what is left of `read_reasoning`.
    reasoning_fits: bool,
}

enum Room {
    Whole,
    /// Its reasoning is not looked at, and reported as unread.
    WithoutReasoning,
    /// Its parts are not loaded, and reported as unread.
    WithoutParts,
    None,
}

impl<'conn> MessageReader<'conn> {
    fn new(conn: &'conn Connection, parts: bool) -> Result<Self, SourceReadError> {
        Ok(Self {
            row: conn.prepare(&keyed_row())?,
            size: conn.prepare(&format!(
                "select {} + {} + {} from session_message where rowid = ?1",
                loaded_bytes("id", SQLITE_CELL_BYTES),
                loaded_bytes("session_id", LOCAL_MAX_STRING_BYTES),
                loaded_bytes("data", SQLITE_CELL_BYTES),
            ))?,
            session: conn.prepare(&session_row())?,
            parts: parts.then(|| PartReader::new(conn)).transpose()?,
            entries: 0,
            reasoning: 0,
            sessions: HashMap::new(),
            session_bytes: SQLITE_ENVELOPE_BYTES,
            unusable: Vec::new(),
            conn,
            unique_ids: None,
        })
    }

    /// Bytes that loading the message row takes; a larger row is not loaded.
    fn stored_bytes(&mut self, rowid: i64) -> Result<usize, SourceReadError> {
        let bytes: i64 = self.size.query_row([rowid], |row| row.get(0))?;
        Ok(usize::try_from(bytes).unwrap_or(0))
    }

    /// The message at `rowid`, selected by the coordinate `time_updated`, or
    /// `None` when `room` refuses its weight. No part payload is kept before.
    fn read(
        &mut self,
        (time_updated, rowid): (i64, i64),
        admission: &mut SqliteAdmission,
        room: impl FnOnce(Weight) -> Room,
    ) -> Result<Option<OpenCodeSessionMessageRecord>, SourceReadError> {
        let mut stored = None;
        stream_sqlite_rows(&mut self.row, [rowid], admission, None, |value| {
            stored = Some(value);
            Ok(())
        })?;
        // The same snapshot selected the key, so its row is there.
        let stored = stored.ok_or_else(|| part_read_error("missing keyed message row"))?;
        let bytes = ["id", "session_id", "data"]
            .iter()
            .filter_map(|column| stored.get(column)?.as_str())
            .map(str::len)
            .sum();
        let mut outline = match &mut self.parts {
            Some(parts) => Some(parts.outline(rowid)?),
            None => None,
        };
        let (part_bytes, part_count, reasoning) = outline.as_ref().map_or((0, 0, 0), |outline| {
            (outline.bytes, outline.len(), outline.reasoning)
        });
        let bounds = bounds();
        match room(Weight {
            row: bytes,
            parts: part_bytes,
            entries_fit: part_count == 0
                || self.entries.saturating_add(part_count) <= bounds.read_entries,
            reasoning_fits: reasoning == 0
                || self.reasoning.saturating_add(reasoning) <= bounds.read_reasoning,
        }) {
            Room::Whole => {}
            Room::WithoutReasoning => outline
                .iter_mut()
                .for_each(PartOutline::leave_out_reasoning),
            Room::WithoutParts => outline = Some(PartOutline::left_out()),
            Room::None => return Ok(None),
        }
        if let Some(outline) = &outline {
            self.entries += outline.len();
            self.reasoning += outline.reasoning;
        }
        let parts = match (&mut self.parts, outline) {
            (Some(reader), Some(outline)) => reader.read(rowid, outline, admission)?,
            _ => Vec::new(),
        };
        let unique_ids = match (usable_id(&stored), self.unique_ids) {
            (Some(_), _) => false,
            (None, Some(known)) => known,
            (None, None) => {
                let known = unique_index(self.conn, &["id"])?.is_some();
                *self.unique_ids.insert(known)
            }
        };
        let mut record = decode_row(rowid, stored, parts, unique_ids);
        record.time_updated = time_updated;
        record.newest = time_updated;
        if let Some(session) = record.stated_session() {
            let known = match self.sessions.entry(session.to_owned()) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let (metadata, unusable) =
                        session_metadata(&mut self.session, session, &mut self.session_bytes)?;
                    self.unusable.extend(unusable);
                    new.insert(metadata)
                }
            };
            record.attestation.merge(known);
        }
        Ok(Some(record))
    }
}

/// The stored bytes of a column that [`keyed_row`] loads.
fn loaded_bytes(column: &str, limit: usize) -> String {
    format!("case when octet_length({column}) <= {limit} then octet_length({column}) else 0 end")
}

/// The agent, model and provider that a session's row states, without those
/// that cannot be one, and the report of that. The row is no message, so an
/// unusable value in it costs that value and is reported once.
fn session_metadata(
    row: &mut rusqlite::Statement<'_>,
    session: &str,
    bytes_left: &mut usize,
) -> Result<(SessionMetadata, Option<Notice>), SourceReadError> {
    let mut stored = Value::Null;
    let model_limit = (*bytes_left).min(SQLITE_CELL_BYTES) as i64;
    // Its columns are bounded, and only the metadata is kept.
    stream_sqlite_rows(
        row,
        rusqlite::params![session, model_limit],
        &mut SqliteAdmission::default(),
        None,
        |value| {
            stored = value;
            Ok(())
        },
    )?;
    *bytes_left -= stored["model"]
        .as_str()
        .map_or(0, str::len)
        .min(*bytes_left);
    let mut metadata = SessionMetadata::default();
    let model = match &stored["model"] {
        Value::String(model) => serde_json::from_str(model).unwrap_or(Value::Bool(false)),
        model => model.clone(),
    };
    let usable = observe_metadata(&mut metadata, &stored["agent"], &model);
    let notice = (!usable).then(|| Notice {
        message: place(
            "session",
            session,
            stored["shape"].as_str().unwrap_or_default(),
        ),
        session: Some(session.to_owned()),
        seq: 0,
        code: UNUSABLE_SESSION_METADATA,
    });
    Ok((metadata, notice))
}

/// Takes over the usable values among these, and says whether all were.
fn observe_metadata(metadata: &mut SessionMetadata, agent: &Value, model: &Value) -> bool {
    let agent = metadata.agent.observe(agent).is_ok();
    let model = match model {
        Value::Null => true,
        Value::Object(_) => {
            let id = metadata.model.observe(&model["id"]).is_ok();
            metadata.provider.observe(&model["providerID"]).is_ok() && id
        }
        _ => false,
    };
    agent && model
}

/// Checked inside the caller's read snapshot. Only complete v2 tables are
/// read; legacy `message`/`part` tables beside them are ignored. A store
/// without both v2 tables and one missing a required column fail as
/// unsupported: nothing else is read in their place, and an older store never
/// reads as empty. The one exception is an unambiguous older store (see
/// [`is_retired_message_part_store`]), which fails as the retired format.
/// Returns whether the store also keeps content in `session_part`.
pub(super) fn require_session_message_schema(conn: &Connection) -> Result<bool, SourceReadError> {
    if !(sqlite_table_exists(conn, "session_message")? && sqlite_table_exists(conn, "session_v2")?)
    {
        return Err(if is_retired_message_part_store(conn)? {
            SourceReadError::RetiredFormat(super::RETIRED_MESSAGE_PART.code)
        } else {
            SourceReadError::UnsupportedSchema
        });
    }
    require_columns(conn, "session_message", SESSION_MESSAGE_COLUMNS)?;
    require_columns(conn, "session_v2", SESSION_COLUMNS)?;
    session_part::has_part_table(conn)
}

/// Columns every older OpenCode `message` and `part` table has.
const RETIRED_MESSAGE_COLUMNS: &[&str] = &["id", "session_id", "data"];
const RETIRED_PART_COLUMNS: &[&str] = &["id", "session_id", "data"];

/// Schema metadata only: no object of either v2 name exists in any case or
/// kind (table, view, index or trigger), and `message` and `part` are tables
/// with their identifying columns. Anything else, including one v2 table or a
/// v2 name present as a view, stays an unsupported schema. No row is read.
fn is_retired_message_part_store(conn: &Connection) -> Result<bool, SourceReadError> {
    let current_named: bool = conn.query_row(
        "select exists(select 1 from sqlite_master \
         where lower(name) in ('session_v2', 'session_message'))",
        [],
        |row| row.get(0),
    )?;
    if current_named
        || !sqlite_table_exists(conn, "message")?
        || !sqlite_table_exists(conn, "part")?
    {
        return Ok(false);
    }
    Ok(has_columns(conn, "message", RETIRED_MESSAGE_COLUMNS)?
        && has_columns(conn, "part", RETIRED_PART_COLUMNS)?)
}

fn require_columns(
    conn: &Connection,
    table: &str,
    required: &[&str],
) -> Result<(), SourceReadError> {
    if has_columns(conn, table, required)? {
        Ok(())
    } else {
        Err(SourceReadError::UnsupportedSchema)
    }
}

pub(super) fn has_columns(
    conn: &Connection,
    table: &str,
    required: &[&str],
) -> Result<bool, SourceReadError> {
    let mut stmt = conn.prepare("select lower(name) from pragma_table_info(?1)")?;
    let present = stmt
        .query_map([table], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(required
        .iter()
        .all(|column| present.iter().any(|name| name == column)))
}

#[derive(Debug)]
pub(crate) struct OpenCodeSessionMessageExtraction {
    /// Ascending by `(time_updated, rowid)`: the order windows are cut in,
    /// where a message with a newer part counts by that part.
    /// Evaluation reorders admitted rows by source session and `seq`.
    pub(crate) records: Vec<OpenCodeSessionMessageRecord>,
    /// See [`untimed_records`]. They have no place in that order.
    pub(crate) untimed: Vec<OpenCodeSessionMessageRecord>,
    /// More rows matched than the row limit selected.
    pub(crate) truncated: bool,
    /// When truncated, the first unselected row's `time_updated`.
    pub(crate) next_time_updated: Option<i64>,
    /// Whether the store has a part table. Its reads pass every timestamp.
    pub(crate) parts: bool,
    /// See [`session_part::strays`], [`NOT_SAMPLED`] and
    /// [`TIMESTAMP_CAPACITY_EXCEEDED`].
    pub(crate) notices: Vec<Notice>,
    /// See [`ordered_sessions`]; empty unless the caller asked for it.
    pub(crate) ordered_sessions: BTreeSet<String>,
    /// Of those, the ones whose transcript read does not reach them.
    pub(crate) unfound_sessions: BTreeSet<String>,
    /// None of the rows selected, nor of those stored last, can be read.
    pub(crate) unknown_format: bool,
    /// See [`equal_sessions`].
    pub(crate) equal_sessions: BTreeSet<String>,
    /// See [`look_back`].
    pub(crate) look_back: Vec<EarlierRows>,
}

/// The text of an input, to compare with the text of a streaming one. White
/// space between tokens does not count. Another order of the fields does: then
/// both calls are evaluated.
fn request_text(input: Option<&Value>) -> String {
    let Some(Value::String(streamed)) = input else {
        return input.map(Value::to_string).unwrap_or_default();
    };
    let mut quoted = false;
    let mut escaped = false;
    streamed
        .chars()
        .filter(|&character| {
            if quoted {
                quoted = escaped || character != '"';
                escaped = !escaped && character == '\\';
                return true;
            }
            quoted = character == '"';
            !character.is_ascii_whitespace()
        })
        .collect()
}

/// Something a read has to report that none of its records shows, by the message
/// it concerns.
#[derive(Debug)]
pub(crate) struct Notice {
    pub(crate) message: String,
    /// The message's session, or the one a part names when there is none.
    pub(crate) session: Option<String>,
    /// The message's position, the part's where the message is not in the store, or
    /// how many units the notice stands for (see
    /// [`stands_for`](crate::acquisition::QuarantinedUnit::stands_for)).
    pub(crate) seq: u64,
    /// Its quarantine code.
    pub(crate) code: &'static str,
}

impl Notice {
    /// From a message id, a session id and a position, whatever they hold.
    pub(super) fn of_row(row: &rusqlite::Row<'_>, code: &'static str) -> rusqlite::Result<Self> {
        let text = |index| {
            Ok::<_, rusqlite::Error>(match row.get_ref(index)? {
                ValueRef::Text(text) if text.len() <= LOCAL_MAX_STRING_BYTES => {
                    Some(String::from_utf8_lossy(text).into_owned())
                }
                _ => None,
            })
        };
        Ok(Self {
            message: text(0)?.unwrap_or_default(),
            session: text(1)?.filter(|id| !id.is_empty() && !id.chars().any(char::is_control)),
            seq: match row.get_ref(2)? {
                ValueRef::Integer(seq) => u64::try_from(seq).unwrap_or_default(),
                _ => 0,
            },
            code,
        })
    }
}

/// A message past the bounds of a timestamp that a position cannot stop inside.
pub(crate) const TIMESTAMP_CAPACITY_EXCEEDED: &str = "timestamp_capacity_exceeded";

#[derive(Clone, Debug)]
pub(crate) struct OpenCodeSessionMessageRecord {
    /// The message id, or what stands for one that cannot be used.
    pub(crate) source_id: String,
    /// The store holds only parts of the message, of which each session that names
    /// it has some.
    pub(crate) orphaned: bool,
    /// The session id, or one of the message's own if it states none that can
    /// be used: it is then evaluated alone and joins no other session.
    pub(crate) session_id: String,
    /// `None` when the row has no valid one. Its time places the message then.
    pub(crate) seq: Option<u64>,
    /// The update coordinate this row was selected by: its own, or its newest
    /// part's when its own lies before the read.
    pub(crate) time_updated: i64,
    /// The newest coordinate of what the record holds.
    pub(crate) newest: i64,
    pub(crate) attestation: SessionMetadata,
    /// The message states an agent or model that cannot be one: that value is
    /// left out.
    pub(crate) unusable_metadata: bool,
    /// The message holds a field of a shape OpenCode does not write beside what
    /// it says: that field is left out.
    pub(crate) unusable_content: bool,
    /// The first of the row's own columns that cannot be used, by its code.
    pub(crate) unusable: Option<&'static str>,
    /// What names a damaged row, see [`place`].
    pub(crate) place: Option<String>,
    pub(crate) occurrence_time: Option<String>,
    pub(crate) body: OpenCodeSessionMessageBody,
    /// Parts that `body` does not hold: those of a message that is not from the
    /// assistant, which OpenCode never writes, and those of a row that is too
    /// large to read.
    pub(crate) beside: Vec<OpenCodeAssistantEntry>,
    /// The message has parts. An entry the adapter does not know is then left
    /// out alone instead of failing the source.
    pub(crate) split: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum OpenCodeSessionMessageBody {
    User {
        text: Option<String>,
    },
    Assistant {
        /// `None` when `content` is not an array and the message has no parts.
        content: Option<Vec<OpenCodeAssistantEntry>>,
    },
    Shell(OpenCodeShell),
    /// A recognized message without canonical meaning in this adapter
    /// (agent/model/location switches, synthetic, system, skill, compaction, idle).
    Auxiliary(RecordKind),
    Unsupported,
    /// A row whose `data` cell exceeds the admission cell limit; it was not
    /// read. The kind comes from the `type` column alone.
    Oversized(RecordKind),
    /// A row whose `type` or `data` OpenCode does not write that way. Its parts
    /// are still beside it.
    Damaged(RecordKind),
}

#[derive(Clone, Debug)]
pub(crate) struct OpenCodeAssistantEntry {
    /// The entry's place in the message, which identity uses: its index in an
    /// inline `content` array, or its `session_part` ordinal.
    pub(crate) child: u32,
    pub(crate) content: OpenCodeAssistantContent,
}

#[derive(Clone, Debug)]
pub(crate) enum OpenCodeAssistantContent {
    Text(Option<String>),
    /// Recognized; raw reasoning is not retained.
    Reasoning,
    Tool(Box<OpenCodeAssistantTool>),
    Unsupported,
    /// Evidence the store holds, or must hold, that was not read, by its
    /// quarantine code. The rest of the message is mapped.
    Unread(&'static str),
}

/// Quarantine code of a finished step that ended to run tools in a message
/// that holds no tool call. OpenCode stores the calls with the step, so they
/// are somewhere this reader does not look.
const TOOL_CALLS_NOT_FOUND: &str = "tool_calls_not_found";

/// Text that a part holds for a message whose own text is in its row.
const MISPLACED: &str = "misplaced_native_part";

/// Inline content that is no array.
const INVALID_CONTENT: &str = "invalid_assistant_content";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenCodeToolStatus {
    Streaming,
    Running,
    Completed,
    Error,
    Unsupported,
}

impl OpenCodeToolStatus {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Error)
    }

    fn progress(self) -> u8 {
        match self {
            Self::Unsupported => 0,
            Self::Streaming => 1,
            Self::Running => 2,
            Self::Completed | Self::Error => 3,
        }
    }
}

impl OpenCodeAssistantContent {
    /// Whether the entry is of a form this release knows.
    fn is_known(&self) -> bool {
        match self {
            Self::Text(text) => text.is_some(),
            Self::Tool(tool) => !tool.malformed && tool.status != OpenCodeToolStatus::Unsupported,
            Self::Unsupported => false,
            Self::Reasoning | Self::Unread(_) => true,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct OpenCodeAssistantTool {
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    /// Source-reported `executed`. OpenCode sets it from provider execution, so
    /// `false` does not prove that no local execution happened.
    pub(crate) executed: Option<bool>,
    pub(crate) status: OpenCodeToolStatus,
    /// Streaming input is the raw string; later states carry the input object.
    pub(crate) input: Option<Value>,
    /// Completed: all-text content joined as direct text (upstream joins shell
    /// result messages the same way), otherwise the `content` array with
    /// `data:` URI payloads reduced to their media type. Error: `error.message`
    /// as direct text, or the structured `error` object when it has none.
    pub(crate) result: Option<Value>,
    /// Reported `error.type`, and bytes of `data:` URI payloads not retained.
    pub(crate) result_facts: Option<Box<OpenCodeToolResultFacts>>,
    pub(crate) created: Option<String>,
    pub(crate) ran: Option<String>,
    pub(crate) completed: Option<String>,
    /// Settlement the `shell` tool reported in its completed metadata.
    pub(crate) shell_settlement: Option<Box<OpenCodeShellSettlement>>,
    /// It has no state, or one without a status.
    pub(crate) malformed: bool,
    /// The input has a type its status does not allow; the rest is as expected.
    pub(crate) invalid_input: bool,
    /// The blocks of a result that is several texts, which `result` joins.
    pub(crate) result_texts: Option<Box<Value>>,
    /// The code of what the call is evaluated without.
    pub(crate) contained: Option<&'static str>,
}

impl OpenCodeAssistantTool {
    fn streams(&self) -> bool {
        self.status == OpenCodeToolStatus::Streaming
    }

    /// Whether two entries of one name and with one outcome at most have the
    /// same request. Streaming input is the text of it so far, so it is the
    /// same one while the other continues it.
    fn is_same_request(&self, text: &RequestText, other: &Self, other_text: &RequestText) -> bool {
        if !self.streams() && !other.streams() {
            return self.input == other.input;
        }
        let (text, other_text) = (text.of(self), other_text.of(other));
        self.streams() && other_text.starts_with(text)
            || other.streams() && text.starts_with(other_text)
    }

    /// Whether two entries with one id are one call at different moments: the
    /// same request, and no two different outcomes.
    fn is_same_call(&self, text: &RequestText, other: &Self, other_text: &RequestText) -> bool {
        self.name == other.name
            && (!(self.status.is_terminal() && other.status.is_terminal())
                || self.status == other.status
                    && self.result == other.result
                    && self.result_facts == other.result_facts
                    && self.shell_settlement == other.shell_settlement)
            && self.is_same_request(text, other, other_text)
    }

    /// Whether this entry of the same call says more than `other`.
    fn is_further(&self, text: &RequestText, other: &Self, other_text: &RequestText) -> bool {
        self.status.progress() > other.status.progress()
            || self.streams() && other.streams() && text.of(self).len() > other_text.of(other).len()
    }

    /// Why the entry cannot be mapped, as a stable code and its detail.
    pub(crate) fn defect(&self) -> Option<(&'static str, &'static str)> {
        if self.malformed {
            Some((
                "invalid_tool_state",
                "OpenCode tool entry state is malformed",
            ))
        } else if self.status == OpenCodeToolStatus::Unsupported {
            Some((
                "unknown_tool_status",
                "OpenCode tool lifecycle status is not supported",
            ))
        } else if self.invalid_input {
            Some((
                INVALID_TOOL_INPUT,
                "OpenCode tool entry input has a type its status does not allow",
            ))
        } else {
            None
        }
    }

    /// Whether the entry holds a request that can be evaluated by itself.
    pub(crate) fn has_request(&self) -> bool {
        matches!(self.input, Some(Value::Object(_) | Value::String(_)))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct OpenCodeToolResultFacts {
    pub(crate) error_type: Option<String>,
    pub(crate) omitted_bytes: Option<u64>,
}

/// The `shell` tool writes `{status, truncated, exit?, signal?, timeout?,
/// shellID?}` into its completed state only after the command was authorized,
/// ran and settled (`packages/core/src/tool/plugin/shell.ts`,
/// `packages/core/src/shell/result.ts`). A background command returns with
/// `status: "running"` instead and is not a settlement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OpenCodeShellSettlement {
    pub(crate) exit: Option<i64>,
    pub(crate) signal: Option<String>,
    pub(crate) timeout: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenCodeShellStatus {
    Running,
    Exited,
    Timeout,
    Killed,
    Unsupported,
}

#[derive(Clone, Debug)]
pub(crate) struct OpenCodeShell {
    pub(crate) shell_id: Option<String>,
    pub(crate) command: Option<String>,
    pub(crate) status: OpenCodeShellStatus,
    pub(crate) exit: Option<i64>,
    pub(crate) output: Option<String>,
    pub(crate) created: Option<String>,
    pub(crate) completed: Option<String>,
    /// It states no command, so nothing of it can be evaluated.
    pub(crate) malformed: bool,
    /// One of its other fields cannot be read, and is left out.
    pub(crate) unusable_content: bool,
}

/// One source-reported tool call within a native unit, for accounting only.
pub(crate) struct OpenCodeToolAccounting<'a> {
    /// The entry the call is, as in [`OpenCodeAssistantEntry::child`].
    pub(crate) child: u32,
    pub(crate) name: Option<&'a str>,
    pub(crate) timestamp: Option<&'a str>,
    /// Request-side strings only (tool input, user shell command); returned
    /// results, errors and output are not activity.
    pub(crate) contribution_strings: Vec<String>,
}

pub(crate) const SHELL_TOOL_NAME: &str = "shell";

impl OpenCodeSessionMessageRecord {
    /// The session the row states, if it can be used.
    pub(crate) fn stated_session(&self) -> Option<&str> {
        (!self.session_id.starts_with(SESSION_MARKER_PREFIX)).then_some(&self.session_id)
    }

    /// What a report about the row names it by. The place of a damaged one
    /// changes with it; the id of a message does not.
    pub(crate) fn reported_id(&self) -> &str {
        match &self.place {
            Some(place) if self.source_id.starts_with(ID_SUBSTITUTE) => place,
            _ => &self.source_id,
        }
    }

    pub(crate) fn unit(
        &self,
        code: &'static str,
        bound: Option<CanonicalBoundContext>,
    ) -> QuarantinedUnit {
        let damage = code == INVALID_NATIVE_ROW || Some(code) == self.unusable;
        let native_id = match &self.place {
            Some(place) if damage => place,
            _ => self.reported_id(),
        };
        QuarantinedUnit {
            session_id: Some(self.session_id.clone()),
            native_id: native_id.to_owned(),
            source_sequence: self.seq.unwrap_or_default(),
            code,
            bound,
        }
    }

    /// Classification of this native unit: one row, plus each tool call it holds
    /// and each terminal outcome reported in the same entry.
    pub(crate) fn accounting_kinds(&self) -> Vec<RecordKind> {
        let mut kinds = match &self.body {
            OpenCodeSessionMessageBody::User { .. } => vec![RecordKind::UserMessage],
            OpenCodeSessionMessageBody::Assistant { .. } => vec![RecordKind::AssistantMessage],
            OpenCodeSessionMessageBody::Shell(shell) => {
                let mut kinds = vec![RecordKind::ToolCall];
                if shell.is_terminal() {
                    kinds.push(RecordKind::ToolResult);
                }
                kinds
            }
            OpenCodeSessionMessageBody::Auxiliary(kind)
            | OpenCodeSessionMessageBody::Oversized(kind)
            | OpenCodeSessionMessageBody::Damaged(kind) => vec![*kind],
            OpenCodeSessionMessageBody::Unsupported => vec![RecordKind::Other],
        };
        for (_, tool) in self.entry_tools() {
            kinds.push(RecordKind::ToolCall);
            if tool.status.is_terminal() {
                kinds.push(RecordKind::ToolResult);
            }
        }
        kinds
    }

    /// The tool calls among the message's entries, by their place.
    fn entry_tools(&self) -> impl Iterator<Item = (u32, &OpenCodeAssistantTool)> {
        let content = match &self.body {
            OpenCodeSessionMessageBody::Assistant { content } => content.as_deref(),
            _ => None,
        };
        content
            .unwrap_or_default()
            .iter()
            .chain(&self.beside)
            .filter_map(|entry| match &entry.content {
                OpenCodeAssistantContent::Tool(tool) => Some((entry.child, &**tool)),
                _ => None,
            })
    }

    pub(crate) fn tool_accounting(&self) -> Vec<OpenCodeToolAccounting<'_>> {
        let shell = match &self.body {
            OpenCodeSessionMessageBody::Shell(shell) => Some(OpenCodeToolAccounting {
                child: 0,
                name: Some(SHELL_TOOL_NAME),
                timestamp: shell.created.as_deref(),
                contribution_strings: shell.command.iter().cloned().collect(),
            }),
            _ => None,
        };
        shell
            .into_iter()
            .chain(
                self.entry_tools()
                    .map(|(child, tool)| OpenCodeToolAccounting {
                        child,
                        name: tool.name.as_deref(),
                        timestamp: tool.created.as_deref(),
                        contribution_strings: tool
                            .input
                            .iter()
                            .flat_map(collect_string_values)
                            .collect(),
                    }),
            )
            .collect()
    }
}

impl OpenCodeShell {
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self.status,
            OpenCodeShellStatus::Exited
                | OpenCodeShellStatus::Timeout
                | OpenCodeShellStatus::Killed
        )
    }

    /// Whether anything is known of how it ended.
    pub(crate) fn has_outcome(&self) -> bool {
        self.is_terminal()
            && (self.status != OpenCodeShellStatus::Exited
                || self.exit.is_some()
                || self.output.is_some())
    }
}

pub(super) fn extract_session_messages(
    conn: &Connection,
    read: SourceRead,
    parts: bool,
    admission: &mut SqliteAdmission,
) -> Result<OpenCodeSessionMessageExtraction, SourceReadError> {
    let options = read.options;
    let limit = options.message_limit.max(1);
    if !read.continues && untimed_format(conn)? {
        return Err(part_read_error("invalid message update times"));
    }
    // The unread messages have parts, which is what selects them below the
    // position; where they start is not known.
    let from = options.message_min_time_updated.map(|from| {
        if parts && read.finds_unread_parts {
            i64::MIN
        } else {
            from
        }
    });
    // One more than the read takes, so the row limit sees that there are more.
    let late = |late, limit: i64| {
        parts
            .then(|| session_part::late_messages(conn, late, limit))
            .transpose()
    };
    if let Some(high_water) = options.message_resume_high_water {
        // Same snapshot, before selection. Newest rowids are
        // scanned first and non-integer coordinates never count.
        let reaches_high_water = conn
            .query_row(
                "select 1 from session_message where typeof(time_updated) = 'integer' and time_updated >= ?1 order by rowid desc limit 1",
                [high_water],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
            || late(Late::From(high_water), 1)?.is_some_and(|(late, _)| !late.is_empty());
        if !reaches_high_water {
            return Err(SourceReadError::ResumeRegressed);
        }
    }
    let late = late(
        from.map_or(Late::Newest, Late::From),
        limit.saturating_add(1),
    )?;
    let (late, late_from) = late.map_or((None, None), |(late, next)| (Some(late), next));
    // Once per scan, not per window. A read that starts at the earliest
    // message looks at every part, a routine one at the last ones.
    let mut notices = if parts && !read.continues {
        session_part::strays(conn, from.is_none_or(|from| from == i64::MIN))?
    } else {
        Vec::new()
    };
    let untimed = if read.continues {
        Vec::new()
    } else {
        untimed_rows(conn, &mut notices)?
    };
    let (records, truncated, next_time_updated) = match from {
        Some(min_time_updated) => extract_incremental_messages(
            conn,
            &IncrementalSelection {
                late: late.as_ref(),
                late_from,
                min_time_updated,
                parts_only_below: read.parts_only_below,
                limit,
                page_size: crate::acquisition::SQLITE_PART_LIMIT,
                read_bytes: window_read_bytes(options.message_window_bytes),
            },
            admission,
            &mut notices,
        )?,
        None => (
            extract_bootstrap_messages(conn, limit, late, admission, &mut notices)?,
            // Bootstrap samples the newest rows by design; it is not a cut backlog.
            false,
            None,
        ),
    };
    let unknown_format =
        !records.is_empty() && !records.iter().any(is_readable) && !last_rows_readable(conn)?;
    if unknown_format && records.iter().all(is_damaged) {
        return Err(invalid_message());
    }
    let read_bytes = window_read_bytes(options.message_window_bytes);
    let mut left = read_bytes.min(bounds().sample_bytes);
    let mut untimed = untimed_records(conn, parts, &untimed, &mut left, &records, &mut notices)?;
    if parts && !read.continues {
        let all = from.is_none_or(|from| from == i64::MIN);
        untimed.extend(orphaned_records(conn, all, left, &mut notices)?);
    }
    let all = || records.iter().chain(&untimed);
    Ok(OpenCodeSessionMessageExtraction {
        truncated,
        next_time_updated,
        parts,
        notices,
        ordered_sessions: BTreeSet::new(),
        unfound_sessions: BTreeSet::new(),
        unknown_format,
        equal_sessions: equal_sessions(conn, all())?,
        look_back: Vec::new(),
        records,
        untimed,
    })
}

/// Session ids anywhere in the store that are reported as the same session as
/// one of `records` stored in another form: the id stored as reported, if there
/// is one, and up to two others, which decide whether the stored one is
/// ambiguous. A session stored under the id it is reported by needs no lookup,
/// so a store of ordinary ids pays nothing.
fn equal_sessions<'a>(
    conn: &Connection,
    records: impl Iterator<Item = &'a OpenCodeSessionMessageRecord>,
) -> Result<BTreeSet<String>, SourceReadError> {
    let reported = |stored: &str| {
        CorrelationId::source_reported(stored)
            .ok()
            .map(|id| id.value().to_owned())
    };
    let mut others = records
        .map(|record| record.session_id.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|stored| reported(stored).filter(|id| id != stored))
        .map(|reported| (reported, 0usize))
        .collect::<BTreeMap<_, _>>();
    let mut equal = BTreeSet::new();
    if others.is_empty() {
        return Ok(equal);
    }
    let mut statement =
        conn.prepare("select session_id from session_message where typeof(session_id) = 'text'")?;
    let mut rows = statement.query([])?;
    let mut previous = String::new();
    while let Some(row) = rows.next()? {
        // An id that is not UTF-8 is no session that can be reported.
        let Ok(stored) = row.get_ref(0)?.as_str() else {
            continue;
        };
        if stored == previous {
            continue;
        }
        stored.clone_into(&mut previous);
        if others.contains_key(stored) {
            equal.insert(stored.to_owned());
        } else if !stored.is_ascii()
            && let Some(count) = reported(stored).and_then(|id| others.get_mut(&id))
            && *count < 2
            && equal.insert(stored.to_owned())
        {
            *count += 1;
        }
    }
    Ok(equal)
}

/// The rows stored last that tell another format from damage. OpenCode writes
/// every new row in one format, so damage would have to hit all of these.
const FORMAT_ROWS: i64 = 10;

fn is_damaged(record: &OpenCodeSessionMessageRecord) -> bool {
    matches!(record.body, OpenCodeSessionMessageBody::Damaged(_))
}

/// Whether the row is of a format this release knows: some of what it says can
/// be read, or it says nothing. A message type that is not known fails a scan
/// by itself, and parts are rows of their own.
fn is_readable(record: &OpenCodeSessionMessageRecord) -> bool {
    match &record.body {
        OpenCodeSessionMessageBody::Damaged(_) => false,
        OpenCodeSessionMessageBody::User { text } => text.is_some(),
        OpenCodeSessionMessageBody::Shell(shell) => {
            !shell.malformed && shell.status != OpenCodeShellStatus::Unsupported
        }
        OpenCodeSessionMessageBody::Assistant { content } => {
            record.split
                || content.as_ref().is_some_and(|content| {
                    content.is_empty() || content.iter().any(|entry| entry.content.is_known())
                })
        }
        OpenCodeSessionMessageBody::Auxiliary(_)
        | OpenCodeSessionMessageBody::Oversized(_)
        | OpenCodeSessionMessageBody::Unsupported => true,
    }
}

/// Whether a read that found no readable row found damage: one of the rows
/// stored last is readable. A store that fails keeps its position, so nothing
/// is passed until it is.
fn last_rows_readable(conn: &Connection) -> Result<bool, SourceReadError> {
    let rows = conn
        .prepare(
            "select rowid, typeof(time_updated) = 'integer' from session_message \
             order by rowid desc limit ?1",
        )?
        .query_map([FORMAT_ROWS], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut reader = MessageReader::new(conn, false)?;
    for (rowid, timed) in rows {
        if timed
            && let Some(record) =
                reader.read((0, rowid), &mut SqliteAdmission::default(), |_| Room::Whole)?
            && is_readable(&record)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether none of the rows stored last has a time. No read selects them, so
/// the older ones would make such a store look readable for good.
fn untimed_format(conn: &Connection) -> Result<bool, SourceReadError> {
    Ok(conn.query_row(
        "select count(*) > 0 and ifnull(max(typeof(time_updated) = 'integer'), 0) = 0 \
         from (select time_updated from session_message order by rowid desc limit ?1)",
        [FORMAT_ROWS],
        |row| row.get(0),
    )?)
}

/// Rows whose `time_updated` is no integer, the ones stored last first. They have
/// no place in the order, so no position passes or waits for them. Finding
/// one takes a look at every row, as the selection of a read does: OpenCode
/// keeps no index on that time.
fn untimed_rows(conn: &Connection, notices: &mut Vec<Notice>) -> Result<Vec<i64>, SourceReadError> {
    let bounds = bounds();
    let mut found = 0u64;
    let mut rowids = Vec::new();
    let named = conn
        .prepare(&format!(
            "select rowid, {}, count(*) over () from session_message \
             where typeof(time_updated) <> 'integer' \
             order by rowid desc limit ?1",
            message_shape()
        ))?
        .query_map([bounds.named as i64], |row| {
            found = row.get::<_, i64>(2)?.unsigned_abs();
            let rowid = row.get::<_, i64>(0)?;
            rowids.push(rowid);
            Ok(Notice {
                message: place(&format!("row-{rowid}"), "", &row.get::<_, String>(1)?),
                session: None,
                seq: 0,
                code: UNTIMED_NATIVE_ROW,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let unnamed = found - named.len() as u64;
    if unnamed > 0 {
        // First, where a caller that shortens the list itself still has it.
        notices.insert(
            0,
            Notice {
                message: String::new(),
                session: None,
                seq: unnamed,
                code: UNTIMED_NOT_NAMED,
            },
        );
    }
    notices.extend(named);
    Ok(rowids)
}

/// The calls among the parts whose message is gone, by the message and the session
/// they name. Each part is listed whether it is evaluated or not (see
/// [`session_part::strays`]), and as not read if it is not. The table holds a
/// message and an ordinal once, so two parts are one call only where either cannot
/// be used: each of those is known by its row.
fn orphaned_records(
    conn: &Connection,
    all: bool,
    left: usize,
    notices: &mut [Notice],
) -> Result<Vec<OpenCodeSessionMessageRecord>, SourceReadError> {
    let mut records = BTreeMap::<_, OpenCodeSessionMessageRecord>::new();
    let (calls, not_read) = session_part::orphaned_calls(conn, all, left)?;
    let place = |part: &Notice| (part.message.clone(), part.session.clone(), part.seq);
    let not_read = not_read.iter().map(place).collect::<BTreeSet<_>>();
    for notice in notices {
        if notice.code == ORPHANED_PART && not_read.contains(&place(notice)) {
            notice.code = ORPHANED_PART_NOT_READ;
        }
    }
    for call in calls {
        let session = row_session(&call.session);
        // Text that is not ASCII can be one id in two forms.
        let usable = call.message.as_deref().filter(|id| {
            call.placed && id.is_ascii() && is_identifier(id) && !id.starts_with(ID_SUBSTITUTE)
        });
        let source_id = usable.map_or_else(
            || {
                // A rowid is given again after a deletion, a call's own id is not.
                let OrphanedCall { rowid, message, .. } = &call;
                let call_id = match &call.entry.content {
                    OpenCodeAssistantContent::Tool(tool) => tool.id.as_deref(),
                    _ => None,
                };
                let basis = format!("part\0{rowid}\0{message:?}\0{}\0{call_id:?}", call.session);
                format!("{ID_SUBSTITUTE}{}", evidence_hash(&basis))
            },
            ToOwned::to_owned,
        );
        let session_id = session.map_or_else(
            || format!("{SESSION_MARKER_PREFIX}{}", evidence_hash(&source_id)),
            |(id, _)| id,
        );
        let record = records
            .entry((session_id.clone(), source_id.clone()))
            .or_insert_with(|| OpenCodeSessionMessageRecord {
                source_id,
                orphaned: true,
                session_id,
                seq: None,
                time_updated: i64::MIN,
                newest: i64::MIN,
                attestation: SessionMetadata::default(),
                unusable_metadata: false,
                unusable_content: false,
                unusable: None,
                place: None,
                occurrence_time: None,
                body: OpenCodeSessionMessageBody::Auxiliary(RecordKind::Other),
                beside: Vec::new(),
                split: true,
            });
        record.beside.push(call.entry);
    }
    let mut records = records.into_values().collect::<Vec<_>>();
    for record in &mut records {
        record.beside.sort_by_key(|entry| entry.child);
    }
    Ok(records)
}

/// What the rows of [`untimed_rows`] say, as far as they fit the bounds of a
/// window. Every scan that finds them reads them again, as it does the messages
/// of its overlap. One that `records` holds, by the time of a part, is left out,
/// and one that does not fit is reported as such and hides none after it.
fn untimed_records(
    conn: &Connection,
    parts: bool,
    rowids: &[i64],
    left: &mut usize,
    records: &[OpenCodeSessionMessageRecord],
    notices: &mut Vec<Notice>,
) -> Result<Vec<OpenCodeSessionMessageRecord>, SourceReadError> {
    let mut untimed = Vec::new();
    if rowids.is_empty() {
        return Ok(untimed);
    }
    let bounds = bounds();
    let known = records
        .iter()
        .map(|record| record.source_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut reader = MessageReader::new(conn, parts)?;
    let mut admission = SqliteAdmission::default();
    let mut read = 0;
    let named = notices.iter_mut();
    let mut named = named.filter(|notice| notice.code == UNTIMED_NATIVE_ROW);
    for &rowid in rowids {
        let notice = named.next();
        if read == bounds.untimed || reader.stored_bytes(rowid)? > *left {
            if let Some(notice) = notice {
                notice.code = UNTIMED_NOT_READ;
            }
            continue;
        }
        read += 1;
        let record = reader.read((i64::MIN, rowid), &mut admission, |weight| {
            let whole = weight.row.saturating_add(weight.parts);
            if weight.entries_fit && whole <= *left {
                *left -= whole;
                if weight.reasoning_fits {
                    Room::Whole
                } else {
                    Room::WithoutReasoning
                }
            } else {
                *left -= weight.row.min(*left);
                Room::WithoutParts
            }
        })?;
        untimed.extend(record.filter(|record| !known.contains(record.source_id.as_str())));
    }
    for unusable in reader.unusable {
        let same =
            |known: &Notice| (&known.message, known.code) == (&unusable.message, unusable.code);
        if !notices.iter().any(same) {
            notices.push(unusable);
        }
    }
    Ok(untimed)
}

/// Selected rows in update order, whether the row limit cut the selection,
/// and then the first unselected row's `time_updated`.
type Selected = (Vec<OpenCodeSessionMessageRecord>, bool, Option<i64>);

/// The newest `limit` messages. In a store with parts the sample also ends
/// where it would fill half the admission envelope, and says so: parts are many
/// small rows, and a newest sample that cannot be read would report nothing.
///
/// A message is sampled by its newest change and then placed at its own time,
/// or at the start of the sample if that is later, for the reason that
/// [`EffectiveKeys`] has: the window may be cut before its newest part's time.
fn extract_bootstrap_messages(
    conn: &Connection,
    limit: i64,
    late: Option<HashMap<i64, LateMessage>>,
    admission: &mut SqliteAdmission,
    notices: &mut Vec<Notice>,
) -> Result<Vec<OpenCodeSessionMessageRecord>, SourceReadError> {
    let mut keys = conn
        .prepare(
            "select time_updated, rowid from session_message \
             where typeof(time_updated) = 'integer' \
             order by time_updated desc, rowid desc limit ?1",
        )?
        .query_map([limit], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<(i64, i64)>, _>>()?;
    let mut reader = MessageReader::new(conn, late.is_some())?;
    let late = late.unwrap_or_default();
    let mut unlooked = BTreeSet::new();
    if reader.parts.is_some() {
        keys.retain(|key| !late.contains_key(&key.1));
        keys.extend(late.iter().map(|(rowid, late)| (late.newest, *rowid)));
        keys.sort_unstable_by(|left, right| right.cmp(left));
        keys.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let fit;
        (fit, unlooked) = newest_that_fit(&mut reader, &keys)?;
        if let Some(&(_, rowid)) = keys.get(fit) {
            notices.push(Notice {
                seq: (keys.len() - fit) as u64,
                ..notice(conn, rowid, NOT_SAMPLED)?
            });
        }
        keys.truncate(fit);
        let start = keys.last().map_or(i64::MIN, |key| key.0);
        for key in &mut keys {
            if let Some(late) = late.get(&key.1) {
                key.0 = late.own.max(start);
            }
        }
        keys.sort_unstable_by(|left, right| right.cmp(left));
    }
    keys.reverse();
    let mut records = Vec::with_capacity(keys.len());
    for key in keys {
        // The sample fits half the envelope, so it fits the entry bound too.
        let room = if unlooked.contains(&key.1) {
            Room::WithoutReasoning
        } else {
            Room::Whole
        };
        if let Some(mut record) = reader.read(key, admission, |_| room)? {
            if let Some(late) = late.get(&key.1) {
                record.newest = late.newest;
            }
            records.push(record);
        }
    }
    notices.append(&mut reader.unusable);
    Ok(records)
}

fn notice(conn: &Connection, rowid: i64, code: &'static str) -> Result<Notice, SourceReadError> {
    let mut notice = conn.query_row(
        "select id, session_id, seq from session_message where rowid = ?1",
        [rowid],
        |row| Notice::of_row(row, code),
    )?;
    if !is_identifier(&notice.message) {
        notice.message = format!("row-{rowid}");
    }
    notice.session = notice.session.filter(|id| is_session_id(id));
    Ok(notice)
}

/// How many of `keys`, newest first, fit half the envelope with what a read
/// loads of their parts; at least one. With them the messages whose reasoning no
/// longer fits: that shortens no sample, as nothing later would read the others.
fn newest_that_fit(
    reader: &mut MessageReader,
    keys: &[(i64, i64)],
) -> Result<(usize, BTreeSet<i64>), SourceReadError> {
    let bounds = bounds();
    let (mut bytes, mut rows, mut reasoning) = (0usize, 0usize, 0usize);
    let mut unlooked = BTreeSet::new();
    for (index, key) in keys.iter().enumerate() {
        bytes = bytes.saturating_add(reader.stored_bytes(key.1)?);
        rows = rows.saturating_add(1);
        if let Some(parts) = &mut reader.parts {
            let outline = parts.outline(key.1)?;
            bytes = bytes.saturating_add(outline.bytes);
            rows = rows.saturating_add(outline.len());
            if reasoning.saturating_add(outline.reasoning) <= bounds.read_reasoning {
                reasoning += outline.reasoning;
            } else {
                unlooked.insert(key.1);
            }
        }
        if bytes > bounds.sample_bytes || rows > bounds.read_entries {
            return Ok((index.max(1), unlooked));
        }
    }
    Ok((keys.len(), unlooked))
}

/// Stored `data` bytes one incremental read takes for a window of this
/// retained budget. Retained semantics repeat tool arguments on each stage,
/// so twice the budget holds at least a full window while a read from a
/// large backlog stops long before the row or admission envelope limits.
fn window_read_bytes(window_bytes: Option<usize>) -> usize {
    window_bytes
        .map_or(MAX_CANONICAL_RETAINED_BYTES, |bytes| {
            bytes.min(MAX_CANONICAL_RETAINED_BYTES)
        })
        .saturating_mul(2)
}

/// Messages of the first timestamp that a read has no room for. They are not
/// loaded, and the position passes them, so each one is counted and the first
/// ones are named.
#[derive(Default)]
struct LeftOut {
    count: usize,
    timestamp: i64,
}

impl LeftOut {
    fn add(
        &mut self,
        conn: &Connection,
        (timestamp, rowid): (i64, i64),
        notices: &mut Vec<Notice>,
    ) -> Result<(), SourceReadError> {
        self.count += 1;
        self.timestamp = timestamp;
        if self.count <= bounds().named {
            notices.push(notice(conn, rowid, TIMESTAMP_CAPACITY_EXCEEDED)?);
        }
        Ok(())
    }

    fn finish(self, notices: &mut Vec<Notice>) {
        let unnamed = self.count.saturating_sub(bounds().named);
        if unnamed > 0 {
            // First, where a caller that shortens the list itself still has it.
            notices.insert(
                0,
                Notice {
                    message: self.timestamp.to_string(),
                    session: None,
                    seq: unnamed as u64,
                    code: TIMESTAMP_NOT_NAMED,
                },
            );
        }
    }
}

/// One incremental read: every message whose effective coordinate is at least
/// `min_time_updated`, in ascending order.
pub(super) struct IncrementalSelection<'late> {
    /// See [`session_part::late_messages`]; `None` in a store without parts.
    pub(super) late: Option<&'late HashMap<i64, LateMessage>>,
    /// Where the first late message is that `late` does not hold. Those it holds
    /// come before that, so a read that ends there has read some.
    pub(super) late_from: Option<i64>,
    pub(super) min_time_updated: i64,
    /// Below this coordinate only messages with parts are selected.
    pub(super) parts_only_below: Option<i64>,
    pub(super) limit: i64,
    pub(super) page_size: i64,
    pub(super) read_bytes: usize,
}

pub(super) fn extract_incremental_messages(
    conn: &Connection,
    selection: &IncrementalSelection,
    admission: &mut SqliteAdmission,
    notices: &mut Vec<Notice>,
) -> Result<Selected, SourceReadError> {
    let mut left_out = LeftOut::default();
    let mut reader = MessageReader::new(conn, selection.late.is_some())?;
    let selected = select_messages(
        conn,
        selection,
        &mut reader,
        admission,
        notices,
        &mut left_out,
    )?;
    notices.append(&mut reader.unusable);
    admission.note_parts(reader.entries, reader.reasoning);
    left_out.finish(notices);
    Ok(selected)
}

fn select_messages(
    conn: &Connection,
    selection: &IncrementalSelection,
    reader: &mut MessageReader,
    admission: &mut SqliteAdmission,
    notices: &mut Vec<Notice>,
    left_out: &mut LeftOut,
) -> Result<Selected, SourceReadError> {
    let mut keys = EffectiveKeys::new(
        conn,
        selection.late,
        selection.min_time_updated,
        selection.parts_only_below,
        selection.page_size,
    )?;
    let mut records: Vec<OpenCodeSessionMessageRecord> = Vec::new();
    let mut read = 0usize;
    while let Some(key) = keys.next()? {
        if selection.late_from.is_some_and(|late| key.0 >= late) {
            break;
        }
        // A reduced evaluation target cannot divide the first timestamp
        // group: the cursor has no within-group coordinate. Keep that group
        // readable up to the unchanged production read budget, so evaluation
        // can quarantine it if necessary.
        let first = records.is_empty();
        let first_group = records
            .first()
            .is_some_and(|record| record.time_updated == key.0);
        let fits = |total| {
            total <= selection.read_bytes || first_group && total <= window_read_bytes(None)
        };
        // In a store with parts that group is always passed: what no longer
        // fits is reported instead of stopping every later read. Without
        // parts, a group that fills a read fails it.
        let pass = first_group && selection.late.is_some();
        if pass {
            let full = records.len() >= bounds().group_rows.max(selection.limit as usize);
            if full || !fits(read.saturating_add(reader.stored_bytes(key.1)?)) {
                left_out.add(conn, key, notices)?;
                continue;
            }
        } else if records.len() as i64 >= selection.limit || left_out.count > 0 {
            // The row limit and the read budget end the read before this row is
            // decoded; its coordinate tells the caller whether the cut splits a
            // `time_updated` group, and the caller rolls to the next window.
            // Messages left out count too: `late` may not reach past them.
            return Ok((records, true, Some(key.0)));
        }
        let record = reader.read(key, admission, |weight| {
            let row = read.saturating_add(weight.row);
            let whole = row.saturating_add(weight.parts);
            // The first row is always taken, so every read advances.
            let whole_fits = fits(whole) && weight.entries_fit;
            if first || whole_fits && weight.reasoning_fits {
                read = whole;
                Room::Whole
            } else if pass && whole_fits {
                read = whole;
                Room::WithoutReasoning
            } else if pass {
                // Its row fits, its parts do not.
                read = row;
                Room::WithoutParts
            } else {
                Room::None
            }
        })?;
        match record {
            Some(mut record) => {
                // Its parts are read with it, whatever their time.
                if let Some(late) = selection.late.and_then(|late| late.get(&key.1)) {
                    record.newest = record.newest.max(late.newest);
                }
                records.push(record);
            }
            None => return Ok((records, true, Some(key.0))),
        }
    }
    Ok((records, selection.late_from.is_some(), selection.late_from))
}

/// Tool calls a read looks back at in a session. No bundled chain has more
/// between its steps.
const LOOK_BACK_CALLS: usize = 10;

/// The rows a session has before and between those a read selected of it.
#[derive(Debug)]
pub(crate) struct EarlierRows {
    /// The `seq` of the first selected row.
    pub(crate) first: u64,
    /// Without the selected ones, the last first. No row between two of them is
    /// left out.
    pub(crate) records: Vec<OpenCodeSessionMessageRecord>,
}

/// What each selected session did before, for a chain whose first step this
/// read selects no more. The read is done: what these rows hold, or what fails
/// here, changes nothing of it. A session goes without them where one between its
/// selected rows cannot be had, and all of them do without the unique index on
/// `(session_id, seq)`, as finding a session would then read the whole table.
pub(super) fn look_back(
    conn: &Connection,
    read: &OpenCodeSessionMessageExtraction,
    admission: &SqliteAdmission,
) -> Vec<EarlierRows> {
    let mut found = Vec::new();
    // What was found before an error is whole.
    let _ = read_back(conn, read, admission, &mut found);
    found
}

fn read_back(
    conn: &Connection,
    read: &OpenCodeSessionMessageExtraction,
    admission: &SqliteAdmission,
    found: &mut Vec<EarlierRows>,
) -> Result<(), SourceReadError> {
    let Some(index) = unique_index(conn, &["session_id", "seq"])? else {
        return Ok(());
    };
    // A position that is no integer ends the search where it stands.
    let mut keys = conn.prepare(&format!(
        "select rowid, case when typeof(seq) = 'integer' then seq end from session_message \
         indexed by \"{}\" where session_id = ?1 and seq < ?2 and seq >= 0 \
         order by seq desc limit ?3",
        index.replace('"', "\"\"")
    ))?;
    let place = |record: &OpenCodeSessionMessageRecord| Some((record.seq?, record.newest));
    let mut sessions = BTreeMap::<&str, (i64, i64, BTreeSet<u64>)>::new();
    for record in &read.records {
        if let (Some(session), Some((seq, newest))) = (record.stated_session(), place(record)) {
            let (from, last, selected) =
                sessions
                    .entry(session)
                    .or_insert((newest, newest, BTreeSet::new()));
            *from = newest.min(*from);
            *last = newest.max(*last);
            selected.insert(seq);
        }
    }
    let mut untimed = BTreeSet::new();
    for record in &read.untimed {
        untimed.extend(record.stated_session().zip(record.seq));
    }
    // The bounds of all of them go to the sessions that changed last. In a backlog they
    // go to those that come first, as the others may be left to the next window.
    let mut order = sessions.into_iter().collect::<Vec<_>>();
    order.sort_by_key(|(_, (from, last, _))| if read.truncated { *from } else { !*last });

    let bounds = bounds();
    let (session_rows, all_rows) = bounds.look_back_rows;
    let (session_bytes, all_bytes) = bounds.look_back_bytes;
    // Column names and places count there too.
    let mut admission = admission.rest(all_bytes.saturating_mul(2));
    let mut reader = MessageReader::new(conn, read.parts)?;
    (reader.entries, reader.reasoning) = admission.parts();
    // The read has these.
    reader.session_bytes = 0;
    let (mut rows_read, mut bytes_read) = (0, 0usize);
    for (session, (.., selected)) in order {
        let (Some(&first), Some(&last)) = (selected.first(), selected.last()) else {
            continue;
        };
        if rows_read >= all_rows || bytes_read >= all_bytes {
            break;
        }
        let most = session_rows.saturating_add(selected.len());
        let mut rows = keys.query(rusqlite::params![
            session,
            i64::try_from(last).unwrap_or(i64::MAX),
            i64::try_from(most).unwrap_or(i64::MAX)
        ])?;
        let mut records = Vec::new();
        let mut calls = Calls::default();
        let mut bytes = 0usize;
        let mut between = first != last;
        while let Some(row) = rows.next()? {
            let (rowid, seq) = (row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?);
            let Some(seq) = seq.and_then(|seq| u64::try_from(seq).ok()) else {
                break;
            };
            if selected.contains(&seq) || untimed.contains(&(session, seq)) {
                between &= seq != first;
                continue;
            }
            if !between && calls.count >= LOOK_BACK_CALLS
                || records.len() >= session_rows
                || rows_read >= all_rows
            {
                break;
            }
            let fits = |more: usize| {
                bytes.saturating_add(more) <= session_bytes
                    && bytes_read.saturating_add(more) <= all_bytes
            };
            if !fits(reader.stored_bytes(rowid)?) {
                break;
            }
            let mut taken = 0;
            let record = reader.read((0, rowid), &mut admission, |weight| {
                taken = weight.row.saturating_add(weight.parts);
                if fits(taken) && weight.entries_fit && weight.reasoning_fits {
                    Room::Whole
                } else {
                    Room::None
                }
            })?;
            let Some(record) = record else {
                break;
            };
            bytes += taken;
            bytes_read += taken;
            rows_read += 1;
            if !between {
                calls.add(&record);
            }
            records.push(record);
        }
        if !between && !records.is_empty() {
            found.push(EarlierRows { first, records });
        }
    }
    Ok(())
}

/// Counts calls as a chain does that says how many may lie between its steps: one
/// that several entries tell of counts once.
#[derive(Default)]
struct Calls {
    count: usize,
    ids: BTreeSet<String>,
}

impl Calls {
    fn add(&mut self, record: &OpenCodeSessionMessageRecord) {
        self.count += usize::from(matches!(record.body, OpenCodeSessionMessageBody::Shell(_)));
        for (_, tool) in record.entry_tools() {
            let known = tool
                .id
                .as_ref()
                .is_some_and(|id| !self.ids.insert(id.clone()));
            self.count += usize::from(tool.defect().is_none() && !known);
        }
    }
}

/// Starts what stands for a message id that cannot be used. A stated id of this
/// form is replaced as well, so none can be the same.
const ID_SUBSTITUTE: &str = "unusable-record-";

/// The id a row states, if it can be used. One that is reported in another form than it
/// is stored in can be that of another message, whether or not a read sees that one. Every
/// observation of a message holds its id, so one longer than any is replaced too.
fn usable_id(row: &Value) -> Option<&str> {
    let id = row["id"].as_str();
    id.filter(|id| {
        id.len() <= LOCAL_MAX_STRING_BYTES
            && is_reported_as_stored(id)
            && !id.starts_with(ID_SUBSTITUTE)
    })
}

/// Decodes a message row, whose assistant content is `parts` and then its
/// inline entries (see [`super::session_part`]).
fn decode_row(
    rowid: i64,
    row: Value,
    parts: Vec<OpenCodeAssistantEntry>,
    unique_ids: bool,
) -> OpenCodeSessionMessageRecord {
    let stated_id = row["id"].as_str();
    let id = usable_id(&row);
    let session = row_session(&row["session_id"]);
    let has_session = matches!(session, Some((_, true)));
    let seq = row["seq"].as_i64().and_then(|seq| u64::try_from(seq).ok());
    let mut data = row["data"]
        .as_str()
        .and_then(|data| decode::<Map<String, Value>>(data.as_bytes()).ok());
    // OpenCode strips `id` and `type` before storing `data`. The columns say what
    // the row is, whatever a copy there does.
    let copied = data.as_mut().is_some_and(|data| {
        ["id", "type"]
            .into_iter()
            .fold(false, |found, key| data.remove(key).is_some() | found)
    });
    let kind = row["type"].as_str().filter(|kind| !kind.trim().is_empty());
    // A call is one, whatever the row says it is. What the row can tell by its own
    // type stays that, and the call follows it.
    let own = data
        .as_ref()
        .is_some_and(|data| holds_own(kind, data, !parts.is_empty()));
    let told = data.as_ref().filter(|_| !own).and_then(call_kind).or(kind);
    let beside = data
        .as_ref()
        .map_or_else(Vec::new, |data| calls_beside(told, data));
    let occurrence_time = data
        .as_ref()
        .and_then(|data| data.get("time"))
        .and_then(|time| source_time_field(time.get("created"), "created"));
    let source_id = id.map_or_else(
        || {
            // The id itself still tells rows apart where the store keeps it
            // once. A rowid does as well, but is given again after a deletion:
            // what a message never changes tells those two apart.
            let basis = match stated_id {
                // What stands for bytes that are no text can be the same for two.
                Some(id) if unique_ids && !id.contains('\u{fffd}') => format!("id\0{id}"),
                _ => format!(
                    "row\0{rowid}\0{}\0{}\0{}\0{occurrence_time:?}",
                    row["id"], row["session_id"], row["seq"]
                ),
            };
            format!("{ID_SUBSTITUTE}{}", evidence_hash(&basis))
        },
        ToOwned::to_owned,
    );
    // Messages that state the same unusable session stay together. One that
    // states none is joined to no other.
    let session_id = session.map_or_else(
        || format!("{SESSION_MARKER_PREFIX}{}", evidence_hash(&source_id)),
        |(id, _)| id,
    );
    let unusable = if !has_session {
        Some(UNUSABLE_SESSION_ID)
    } else if id.is_none() {
        Some(UNUSABLE_RECORD_ID)
    } else {
        seq.is_none().then_some(UNUSABLE_SEQUENCE)
    };
    let unusable = (told != kind || !beside.is_empty())
        .then_some(INVALID_NATIVE_ROW)
        .or(unusable);
    let mut record = OpenCodeSessionMessageRecord {
        source_id,
        orphaned: false,
        session_id,
        seq,
        time_updated: 0,
        newest: 0,
        attestation: SessionMetadata::default(),
        unusable_metadata: false,
        unusable_content: copied,
        unusable,
        place: None,
        occurrence_time,
        body: OpenCodeSessionMessageBody::Unsupported,
        beside: Vec::new(),
        split: !parts.is_empty(),
    };
    let (Some(kind), Some(data)) = (told, data) else {
        let bytes = row["__telltale_data_bytes"].as_u64();
        let oversized = bytes.is_some_and(|bytes| bytes > SQLITE_CELL_BYTES as u64);
        let record_kind = match kind {
            Some("user") => RecordKind::UserMessage,
            Some("assistant") => RecordKind::AssistantMessage,
            Some("shell") => RecordKind::ToolCall,
            _ => RecordKind::Other,
        };
        record.body = if oversized && kind.is_some() {
            OpenCodeSessionMessageBody::Oversized(record_kind)
        } else {
            OpenCodeSessionMessageBody::Damaged(record_kind)
        };
        record.beside = match record_kind {
            RecordKind::AssistantMessage => with_calls(merge_calls(parts), Vec::new()),
            _ => misplaced(with_calls(parts, Vec::new())),
        };
        if unusable.is_some() || is_damaged(&record) {
            record.place = Some(row_place(rowid, &row));
        }
        return record;
    };
    if unusable.is_some() {
        record.place = Some(row_place(rowid, &row));
    }
    let stated = |name| data.get(name).unwrap_or(&Value::Null);
    record.unusable_metadata =
        !observe_metadata(&mut record.attestation, stated("agent"), stated("model"));
    let mut parts = Some(parts);
    let mut beside = Some(beside);
    record.body = match kind {
        "user" => OpenCodeSessionMessageBody::User {
            text: data
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        "assistant" => OpenCodeSessionMessageBody::Assistant {
            content: assistant_content(&data, parts.take().unwrap_or_default())
                .map(|content| with_calls(content, beside.take().unwrap_or_default())),
        },
        "shell" => {
            let shell = decode_shell(&data);
            record.unusable_content |= shell.unusable_content;
            OpenCodeSessionMessageBody::Shell(shell)
        }
        "agent-switched" | "model-switched" | "location-switched" => {
            OpenCodeSessionMessageBody::Auxiliary(RecordKind::SessionMeta)
        }
        "synthetic" | "system" | "skill" | "compaction" | "idle" => {
            OpenCodeSessionMessageBody::Auxiliary(RecordKind::Other)
        }
        _ => OpenCodeSessionMessageBody::Unsupported,
    };
    let parts = with_calls(parts.unwrap_or_default(), beside.unwrap_or_default());
    record.beside = misplaced(parts);
    record
}

/// Whether a row holds what its type says, beside any call.
fn holds_own(kind: Option<&str>, data: &Map<String, Value>, has_parts: bool) -> bool {
    match kind {
        Some("user") => data.get("text").is_some_and(Value::is_string),
        Some("assistant") => has_parts || data.get("content").is_some_and(Value::is_array),
        Some("shell") => data.get("command").is_some_and(Value::is_string),
        _ => false,
    }
}

/// The calls that a row holds and its type does not account for.
fn calls_beside(told: Option<&str>, data: &Map<String, Value>) -> Vec<OpenCodeAssistantContent> {
    let mut calls = Vec::new();
    if told != Some("assistant")
        && let Some(Value::Array(content)) = data.get("content")
    {
        let held = content
            .iter()
            .filter(|entry| entry["type"] == "tool" || is_call(entry));
        calls.extend(held.map(decode_content));
    }
    if told != Some("shell")
        && let Some(command @ Value::String(_)) = data.get("command")
    {
        let call = serde_json::json!({
            "type": "tool", "name": SHELL_TOOL_NAME,
            "state": {"status": "running", "input": {"command": command}},
        });
        let mut call = decode_content(&call);
        // The row is listed already.
        if let OpenCodeAssistantContent::Tool(tool) = &mut call {
            tool.contained = None;
        }
        calls.push(call);
    }
    calls
}

/// `content`, and `calls` after all that has a place in it. Every entry gets a place
/// of its own.
fn with_calls(
    mut content: Vec<OpenCodeAssistantEntry>,
    calls: Vec<OpenCodeAssistantContent>,
) -> Vec<OpenCodeAssistantEntry> {
    content.extend(
        (session_part::BESIDE..)
            .zip(calls)
            .map(|(child, content)| OpenCodeAssistantEntry { child, content }),
    );
    // A message of more entries than have a place of their own reaches these.
    if content.iter().any(|entry| entry.child >= UNPLACED) {
        let mut taken = BTreeSet::new();
        let last = content.iter().map(|entry| entry.child);
        let mut free = last.filter(|child| *child != u32::MAX).max().unwrap_or(0);
        for entry in &mut content {
            if entry.child != u32::MAX && !taken.insert(entry.child) {
                free = free.saturating_add(1);
                entry.child = free;
            }
        }
        content.sort_by_key(|entry| entry.child);
    }
    content
}

/// What a row is by what it holds, if that is a call.
fn call_kind(data: &Map<String, Value>) -> Option<&'static str> {
    match (data.get("content"), data.get("command")) {
        (Some(Value::Array(content)), _)
            if content
                .iter()
                .any(|entry| entry["type"] == "tool" || is_call(entry)) =>
        {
            Some("assistant")
        }
        (Some(Value::Array(_)), _) => None,
        (_, Some(Value::String(_))) => Some("shell"),
        _ => None,
    }
}

/// Whether an entry has the shape of a call. One that still streams has its input
/// as text.
pub(super) fn is_call(entry: &Value) -> bool {
    is_arguments(&entry["state"]["input"])
}

/// The text of an entry that holds a call as well.
pub(super) fn text_beside_call(entry: &Value) -> Option<String> {
    let text = entry["text"].as_str().filter(|_| entry["type"] == "text");
    text.filter(|_| is_call(entry)).map(ToOwned::to_owned)
}

/// Adds what an entry was read as. The `text` it holds beside a call keeps its
/// place, and the call comes after all that has one: [`with_calls`] tells several
/// apart.
pub(super) fn push_content(
    entries: &mut Vec<OpenCodeAssistantEntry>,
    mut child: u32,
    text: Option<String>,
    content: OpenCodeAssistantContent,
) {
    if text.is_some() {
        entries.push(OpenCodeAssistantEntry {
            child,
            content: OpenCodeAssistantContent::Text(text),
        });
        child = session_part::BESIDE;
    }
    entries.push(OpenCodeAssistantEntry { child, content });
}

/// Whether an observation can carry the id, whatever its length.
fn is_identifier(id: &str) -> bool {
    CorrelationId::source_reported(id).is_ok()
}

/// The session a row states, and whether it is usable. What stands for bytes that
/// are no text can be the same for two, and is none.
fn row_session(row: &Value) -> Option<(String, bool)> {
    let is_text = |id: &str| !id.contains('\u{fffd}');
    stated_session(row).filter(|_| row.as_str().is_none_or(is_text))
}

/// The parts of a message that is not from the assistant. Its own observation
/// is child 0, so they come after it. A call is one wherever it is stored;
/// text is not, because whose it is is not known.
fn misplaced(parts: Vec<OpenCodeAssistantEntry>) -> Vec<OpenCodeAssistantEntry> {
    let mut parts = merge_calls(parts);
    for part in &mut parts {
        part.child = part.child.saturating_add(1);
        if matches!(part.content, OpenCodeAssistantContent::Text(_)) {
            part.content = OpenCodeAssistantContent::Unread(MISPLACED);
        }
    }
    parts
}

fn assistant_content(
    data: &Map<String, Value>,
    parts: Vec<OpenCodeAssistantEntry>,
) -> Option<Vec<OpenCodeAssistantEntry>> {
    let split = !parts.is_empty();
    let (inline, invalid) = match data.get("content") {
        Some(Value::Array(inline)) => (inline.as_slice(), false),
        _ if !split => return None,
        content => (&[][..], content.is_some()),
    };
    let first = parts
        .iter()
        .filter(|entry| entry.child < UNPLACED)
        .map(|entry| entry.child + 1)
        .max()
        .unwrap_or(0);
    let mut content = parts;
    for (entry, child) in inline.iter().zip(first..) {
        push_content(
            &mut content,
            child,
            text_beside_call(entry),
            decode_content(entry),
        );
    }
    if split {
        content = merge_calls(content);
    }
    if invalid {
        content.push(OpenCodeAssistantEntry {
            child: u32::MAX,
            content: OpenCodeAssistantContent::Unread(INVALID_CONTENT),
        });
    }
    let holds_call = content.iter().any(|entry| {
        matches!(
            entry.content,
            OpenCodeAssistantContent::Tool(_)
                | OpenCodeAssistantContent::Unsupported
                | OpenCodeAssistantContent::Unread(_)
        )
    });
    if data.get("finish").and_then(Value::as_str) == Some("tool-calls") && !holds_call {
        content.push(OpenCodeAssistantEntry {
            child: u32::MAX,
            content: OpenCodeAssistantContent::Unread(TOOL_CALLS_NOT_FOUND),
        });
    }
    Some(content)
}

/// Versions of one call that are compared with each further one. A message
/// that repeats an id more often keeps the rest as calls of their own.
const CALL_VERSIONS: usize = 8;

/// [`request_text`] of one entry, written when a comparison first needs it. An
/// entry can be compared with every later one of its message.
#[derive(Default)]
struct RequestText(OnceCell<String>);

impl RequestText {
    fn of(&self, tool: &OpenCodeAssistantTool) -> &str {
        self.0.get_or_init(|| request_text(tool.input.as_ref()))
    }
}

/// A call stored twice is one call. An older release that ran in between
/// writes calls inline that also have a part, and moving the inline entries
/// then appends them after the parts, so both can be parts. The call keeps the
/// place of its first entry, which the move does not change, and the state of
/// the one that got furthest, or the longer text of two that stream. What that one
/// does not say of the execution is taken from the other. Entries that say different
/// things stay apart.
fn merge_calls(content: Vec<OpenCodeAssistantEntry>) -> Vec<OpenCodeAssistantEntry> {
    let mut merged: Vec<OpenCodeAssistantEntry> = Vec::with_capacity(content.len());
    let mut versions: HashMap<String, Vec<(usize, RequestText)>> = HashMap::new();
    for entry in content {
        if let OpenCodeAssistantContent::Tool(tool) = &entry.content
            && tool.defect().is_none()
            && let Some(id) = &tool.id
        {
            let places = versions.entry(id.clone()).or_default();
            let text = RequestText::default();
            let same = places
                .iter_mut()
                .find_map(|(place, known)| match &merged[*place].content {
                    OpenCodeAssistantContent::Tool(first)
                        if first.is_same_call(known, tool, &text) =>
                    {
                        Some((*place, tool.is_further(&text, first, known), known))
                    }
                    _ => None,
                });
            if let Some((place, further, known)) = same {
                let mut other = entry.content;
                if further {
                    *known = text;
                    std::mem::swap(&mut merged[place].content, &mut other);
                }
                if let (
                    OpenCodeAssistantContent::Tool(kept),
                    OpenCodeAssistantContent::Tool(other),
                ) = (&mut merged[place].content, other)
                {
                    // What is wrong with either is said of the one that is kept.
                    other
                        .contained
                        .inspect(|code| add_code(&mut kept.contained, code));
                    kept.executed = kept.executed.or(other.executed);
                    kept.ran = kept.ran.take().or(other.ran);
                }
                continue;
            }
            if places.len() < CALL_VERSIONS {
                places.push((merged.len(), text));
            }
        }
        merged.push(entry);
    }
    merged
}

fn invalid_message() -> SourceReadError {
    part_read_error("invalid session message data")
}

fn non_empty_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(super) fn decode_content(entry: &Value) -> OpenCodeAssistantContent {
    match entry.get("type").and_then(Value::as_str) {
        Some("tool") => OpenCodeAssistantContent::Tool(Box::new(decode_tool(entry))),
        // A call is one, whatever the entry says it is.
        _ if is_call(entry) => {
            let mut tool = decode_tool(entry);
            add_code(&mut tool.contained, UNUSABLE_CONTENT);
            OpenCodeAssistantContent::Tool(Box::new(tool))
        }
        Some("text") => OpenCodeAssistantContent::Text(
            entry
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        ),
        Some("reasoning") => OpenCodeAssistantContent::Reasoning,
        _ => OpenCodeAssistantContent::Unsupported,
    }
}

/// Decodes a call. A field beside its name and input that cannot be read is left
/// out, and costs it nothing else.
fn decode_tool(entry: &Value) -> OpenCodeAssistantTool {
    let mut unusable = false;
    let executed = match entry.get("executed") {
        None => None,
        Some(Value::Bool(executed)) => Some(*executed),
        Some(_) => {
            unusable = true;
            None
        }
    };
    let state = entry.get("state").and_then(Value::as_object);
    let mut malformed = state.is_none();
    let status = match state.and_then(|state| state.get("status")) {
        Some(Value::String(status)) => match status.as_str() {
            "streaming" => OpenCodeToolStatus::Streaming,
            "running" => OpenCodeToolStatus::Running,
            "completed" => OpenCodeToolStatus::Completed,
            "error" => OpenCodeToolStatus::Error,
            _ => OpenCodeToolStatus::Unsupported,
        },
        _ => {
            malformed = true;
            OpenCodeToolStatus::Unsupported
        }
    };
    let input = state.and_then(|state| state.get("input")).cloned();
    // Streaming input is the raw string; called states carry the input object.
    let invalid_input = !matches!(
        (status, &input),
        (OpenCodeToolStatus::Streaming, Some(Value::String(_)))
            | (
                OpenCodeToolStatus::Running
                    | OpenCodeToolStatus::Completed
                    | OpenCodeToolStatus::Error,
                Some(Value::Object(_)),
            )
            | (OpenCodeToolStatus::Unsupported, _)
    );
    let mut facts = OpenCodeToolResultFacts::default();
    let mut result_texts = None;
    let result = match status {
        OpenCodeToolStatus::Completed => match state.and_then(|state| state.get("content")) {
            Some(Value::Array(content)) if !content.is_empty() => {
                let result = completed_result(content, &mut facts);
                if result.is_string() && content.len() > 1 {
                    result_texts = Some(Box::new(Value::Array(content.clone())));
                }
                Some(result)
            }
            _ => {
                unusable = true;
                None
            }
        },
        OpenCodeToolStatus::Error => match state.and_then(|state| state.get("error")) {
            Some(Value::Object(error)) => {
                facts.error_type = error
                    .get("type")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                Some(match error.get("message") {
                    Some(message @ Value::String(_)) => message.clone(),
                    _ => Value::Object(error.clone()),
                })
            }
            _ => {
                unusable = true;
                None
            }
        },
        _ => None,
    };
    let mut containment = Containment::default();
    let mut id = non_empty_string(entry.get("id"));
    containment.call_id(&mut id);
    let (name, unkept) = requested_name(entry, &mut containment);
    let (mut input, mut result) = (input, result);
    containment.names(&mut input);
    containment.names(&mut result);
    let time = entry.get("time");
    unusable |= time.is_some_and(|time| !time.is_object());
    if unusable {
        containment.unusable_content();
    }
    let time_field = |key: &str| time.and_then(|time| source_time_field(time.get(key), key));
    let shell_settlement = match (status, name.as_deref()) {
        (OpenCodeToolStatus::Completed, Some(SHELL_TOOL_NAME)) => {
            state.and_then(|state| shell_settlement(state.get("metadata")?))
        }
        _ => None,
    };
    OpenCodeAssistantTool {
        id,
        name,
        executed,
        status,
        input,
        result,
        result_texts,
        result_facts: (facts != OpenCodeToolResultFacts::default()).then(|| Box::new(facts)),
        created: time_field("created"),
        ran: time_field("ran"),
        completed: time_field("completed"),
        shell_settlement,
        malformed,
        invalid_input,
        contained: containment.code().or(unkept),
    }
}

/// The name of a call, or none, and why one was not kept that is no damage:
/// OpenCode stores a name as the model wrote it, a line break included.
fn requested_name(
    entry: &Value,
    containment: &mut Containment,
) -> (Option<String>, Option<&'static str>) {
    let mut name = non_empty_string(entry.get("name")).filter(|name| !name.trim().is_empty());
    let unkept = name.as_deref().and_then(|name| {
        if name.len() > LOCAL_MAX_STRING_BYTES {
            return Some(UNBOUNDED_VALUE);
        }
        let kept = ToolObservation::new().with_name(name);
        kept.err().map(|error| error.code())
    });
    if unkept.is_some() {
        name = None;
    } else {
        containment.tool_name(&mut name);
    }
    (name, unkept)
}

fn completed_result(content: &[Value], facts: &mut OpenCodeToolResultFacts) -> Value {
    if let Some(text) = crate::tool_operation::joined_texts(content, &["text"], "\n\n") {
        return text;
    }
    Value::Array(
        content
            .iter()
            .map(|part| {
                let mut part = part.clone();
                if part.get("type").and_then(Value::as_str) == Some("file")
                    && let Some(Value::String(uri)) = part.get_mut("uri")
                    && let Some(rest) = uri.strip_prefix("data:")
                {
                    let media = rest.split([';', ',']).next().unwrap_or_default();
                    let kept = format!("data:{media}");
                    let omitted = (uri.len() - kept.len()) as u64;
                    facts.omitted_bytes =
                        Some(facts.omitted_bytes.unwrap_or(0).saturating_add(omitted));
                    *uri = kept;
                }
                part
            })
            .collect(),
    )
}

/// Tool metadata is an open record, so a shape this adapter does not recognize
/// is not a settlement and not a malformed row: it only withholds the claim.
fn shell_settlement(metadata: &Value) -> Option<Box<OpenCodeShellSettlement>> {
    let metadata = metadata.as_object()?;
    if metadata.get("status").and_then(Value::as_str) != Some("completed") {
        return None;
    }
    let exit = match metadata.get("exit") {
        None => None,
        Some(exit) => Some(exit.as_i64()?),
    };
    let signal = match metadata.get("signal") {
        None => None,
        Some(signal) => Some(
            signal
                .as_str()
                .filter(|signal| !signal.is_empty())?
                .to_owned(),
        ),
    };
    let timeout = match metadata.get("timeout") {
        None => false,
        Some(timeout) => timeout.as_bool()?,
    };
    (exit.is_some() || signal.is_some() || timeout).then(|| {
        Box::new(OpenCodeShellSettlement {
            exit,
            signal,
            timeout,
        })
    })
}

/// Decodes a command the user ran. A field beside the command that cannot be read
/// is left out.
fn decode_shell(data: &Map<String, Value>) -> OpenCodeShell {
    let mut unusable = false;
    let status = match data.get("status").and_then(Value::as_str) {
        Some("running") => OpenCodeShellStatus::Running,
        Some("exited") => OpenCodeShellStatus::Exited,
        Some("timeout") => OpenCodeShellStatus::Timeout,
        Some("killed") => OpenCodeShellStatus::Killed,
        _ => {
            unusable = true;
            OpenCodeShellStatus::Unsupported
        }
    };
    let command = data
        .get("command")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let exit = match data.get("exit") {
        None => None,
        Some(exit) => {
            let code = exit.as_i64();
            unusable |= code.is_none();
            code
        }
    };
    let output = match data.get("output") {
        None => None,
        Some(output) => {
            let text = output
                .get("output")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            unusable |= text.is_none();
            text
        }
    };
    let time = data.get("time");
    unusable |= time.is_some_and(|time| !time.is_object());
    let shell_id = non_empty_string(data.get("shellID")).filter(|id| is_identifier(id));
    unusable |= shell_id.is_none() && data.contains_key("shellID");
    let time_field = |key: &str| time.and_then(|time| source_time_field(time.get(key), key));
    let mut shell = OpenCodeShell {
        shell_id,
        malformed: command.is_none(),
        command,
        status,
        exit,
        output,
        created: time_field("created"),
        completed: time_field("completed"),
        unusable_content: unusable,
    };
    // One that exited did so with a code or an output.
    shell.unusable_content |= shell.is_terminal() && !shell.has_outcome();
    shell
}

/// One window of a session's rows for a transcript read.
#[derive(Debug)]
pub(crate) struct SessionTranscriptRows {
    /// Ascending by `seq`.
    pub(crate) records: Vec<OpenCodeSessionMessageRecord>,
    /// Rows of the session follow the last record.
    pub(crate) more: bool,
    /// Stored `data` bytes the window loaded, parts included.
    pub(crate) bytes: usize,
}

#[derive(Debug)]
pub(crate) enum SessionTranscript {
    Rows(SessionTranscriptRows),
    /// A row of the session has no non-negative integer `seq`, or two share one.
    Unordered,
}

/// The sessions of `records` that their transcript read finds by the id they
/// are reported by, and whose rows each hold a distinct non-negative integer
/// `seq`, as it requires, and then those of them the read does not reach. It
/// looks for an id that is reported as a hash in `session_v2`, by a bounded
/// walk ([`unfound_by_hash`]): such a session is ordered, and spends `budget`,
/// when that table lists it by its bytes, and is named as unreached when the
/// walk stops before it. A conflicting row can lie outside the selection, so
/// the whole session is judged, in the caller's snapshot. The store's unique
/// index on `(session_id, seq)` proves the values distinct, and walking a
/// session's part of it shows their types without reading a row. Without that
/// index, for a session `budget` does not cover to its end, and on a read
/// error, nothing is proved, and the scan goes on without it.
pub(super) fn ordered_sessions<'a>(
    conn: &Connection,
    records: impl Iterator<Item = &'a OpenCodeSessionMessageRecord>,
    budget: &TranscriptOrderBudget,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut ordered = BTreeSet::new();
    let Ok(Some(index)) = unique_index(conn, &["session_id", "seq"]) else {
        return Default::default();
    };
    let Ok(mut rows) = conn.prepare(&format!(
        "select count(*), ifnull(max(typeof(seq) != 'integer' or seq < 0), 0) from \
         (select seq from session_message indexed by \"{}\" where session_id = ?1 limit ?2)",
        index.replace('"', "\"\"")
    )) else {
        return Default::default();
    };
    let Ok(mut listed) = conn.prepare("select 1 from session_v2 where id = ?1 collate binary")
    else {
        return Default::default();
    };
    // With another collation, SQLite would walk the table to find each id.
    let by_bytes = compares_bytes(conn, "session_v2").unwrap_or(false);
    let sessions = records
        .filter_map(OpenCodeSessionMessageRecord::stated_session)
        .filter(|session| is_reported_as_stored(session))
        .collect::<BTreeSet<_>>();
    for session in sessions {
        if terminal_session_id(session) != session
            && !(by_bytes && listed.exists([session]).unwrap_or(false))
        {
            continue;
        }
        let left = budget.left();
        // A walk that fails may have looked at every row it was allowed.
        let (count, conflicting) = rows
            .query_row(rusqlite::params![session, left], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, bool>(1)?))
            })
            .unwrap_or((left, true));
        budget.spend(count);
        if count >= left {
            break;
        }
        // The session of a part whose message is gone can have no row at all.
        if !conflicting && count > 0 {
            ordered.insert(session.to_owned());
        }
    }
    // The reader's own bounds, not `budget`: charging that would change what is ordered.
    let unfound = unfound_by_hash(conn, ordered.iter().map(String::as_str), SESSION_SCAN);
    (ordered, unfound)
}

/// A unique index over exactly `columns` of every message row, which compares
/// them by their bytes as the transcript's queries do. With another collation
/// on either side it would tell apart ids the reader takes as one, and SQLite
/// would walk all of it to find a session.
fn unique_index(conn: &Connection, columns: &[&str]) -> rusqlite::Result<Option<String>> {
    if !compares_bytes(conn, "session_message")? {
        return Ok(None);
    }
    let names = conn
        .prepare(
            "select name from pragma_index_list('session_message') \
             where \"unique\" = 1 and partial = 0",
        )?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut keys = conn.prepare(
        "select ifnull(lower(name), '') || ' ' || upper(coll) from pragma_index_xinfo(?1) \
         where key = 1 order by seqno",
    )?;
    let wanted = columns.iter().map(|column| format!("{column} BINARY"));
    let wanted = wanted.collect::<Vec<_>>();
    for name in names {
        let keys = keys
            .query_map([&name], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if keys == wanted {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// [`stored_session_id`]'s queries for this store. Session ids are the
/// primary key of `session_v2`: scanning it needs no DISTINCT (which may sort
/// through SQLite's temp store).
const SESSION_EXACT: &str = "select 1 from session_message where session_id = ?1 limit 1";
const SESSION_SCAN: &str = "select case when octet_length(id) > ?1 then null else id end, \
     octet_length(id) from session_v2 where typeof(id) = 'text' limit ?2";

/// Up to `limit` rows of the session whose terminal id is `session`, from
/// `seq >= from_seq` in `seq` order, in one read snapshot. Rows are read while
/// their stored data fits `read_bytes`, and after the first row also
/// `window_bytes`; a first row over `read_bytes` is not read (no records, and
/// `more`). `path` must be resolved: the store is opened read-only by name,
/// refusing a link in any component.
pub(crate) fn read_session_transcript(
    path: &std::path::Path,
    session: &str,
    from_seq: u64,
    limit: usize,
    read_bytes: usize,
    window_bytes: usize,
) -> Result<SessionTranscript, SourceReadError> {
    use rusqlite::OpenFlags;
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    let snapshot = conn.transaction()?;
    let parts = require_session_message_schema(&snapshot)?;
    let transcript = session_transcript_rows(
        &snapshot,
        parts,
        session,
        from_seq,
        limit,
        read_bytes,
        window_bytes,
    )?;
    snapshot.commit()?;
    Ok(transcript)
}

fn session_transcript_rows(
    conn: &Connection,
    parts: bool,
    session: &str,
    from_seq: u64,
    limit: usize,
    read_bytes: usize,
    window_bytes: usize,
) -> Result<SessionTranscript, SourceReadError> {
    let empty = SessionTranscriptRows {
        records: Vec::new(),
        more: false,
        bytes: 0,
    };
    let Some(stored) = stored_session_id(conn, session, SESSION_EXACT, SESSION_SCAN)? else {
        return Ok(SessionTranscript::Rows(empty));
    };
    let unordered = conn
        .query_row(
            "select 1 from session_message where session_id = ?1 \
             and (typeof(seq) != 'integer' or seq < 0) limit 1",
            [&stored],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if unordered {
        return Ok(SessionTranscript::Unordered);
    }
    let Ok(from_seq) = i64::try_from(from_seq) else {
        return Ok(SessionTranscript::Rows(empty));
    };
    let lookahead = i64::try_from(limit.saturating_add(1))
        .map_err(|_| part_read_error("transcript window overflow"))?;
    let mut keys = conn.prepare(
        "select rowid, seq from session_message where session_id = ?1 and seq >= ?2 \
         order by seq, rowid limit ?3",
    )?;
    let keyed = keys
        .query_map(rusqlite::params![stored, from_seq, lookahead], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if keyed.windows(2).any(|pair| pair[0].1 == pair[1].1) {
        return Ok(SessionTranscript::Unordered);
    }
    let mut rows = SessionTranscriptRows {
        more: keyed.len() > limit,
        ..empty
    };
    let mut reader = MessageReader::new(conn, parts)?;
    let mut admission = SqliteAdmission::default();
    for (key, _) in keyed.into_iter().take(limit) {
        let cap = if rows.records.is_empty() {
            read_bytes
        } else {
            read_bytes.min(window_bytes)
        };
        let loaded = rows.bytes;
        // A transcript is ordered by `seq`, so the coordinate is unused.
        let first = rows.records.is_empty();
        let record = reader.read((0, key), &mut admission, |weight| {
            rows.bytes = loaded.saturating_add(weight.row.saturating_add(weight.parts));
            if rows.bytes <= cap && (first || weight.entries_fit && weight.reasoning_fits) {
                Room::Whole
            } else {
                Room::None
            }
        })?;
        match record {
            Some(record) => rows.records.push(record),
            None => {
                rows.bytes = loaded;
                rows.more = true;
                break;
            }
        }
    }
    Ok(SessionTranscript::Rows(rows))
}
