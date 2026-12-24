//! OpenCode v2 `session_v2`/`session_message` native interpretation.
//!
//! Field meanings follow OpenCode v2.0.27
//! (1f4d07a4a519185955ae8ab2ea3607805509e386): `packages/core/src/database/schema.gen.ts`,
//! `packages/schema/src/session-message.ts`, and `packages/core/src/session/projector.ts`.
//! A message row keeps `id` and `type` in columns and every other field in `data`;
//! `seq` orders a session and `time_updated` changes on every in-place update.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value};
use telltale_schema::event::terminal_session_id;
use telltale_schema::observation::{CorrelationId, MAX_CANONICAL_RETAINED_BYTES};
use telltale_schema::record::RecordKind;

use super::native::{
    OpenCodeSqliteReadOptions, SQLITE_CELL_BYTES, SqliteAdmission, part_read_error,
    source_time_field, sqlite_table_exists, stream_sqlite_rows,
};
use crate::acquisition::{AcquisitionError, Containment, SessionMetadata, TranscriptOrderBudget};
use crate::source_read::{SourceReadError, collect_string_values, limit_error};
use crate::sources::sqlite_session::{
    compares_bytes, is_reported_as_stored, stored_session_id, unfound_by_hash,
};

const SESSION_MESSAGE_COLUMNS: &[&str] =
    &["id", "session_id", "type", "seq", "time_updated", "data"];
const SESSION_COLUMNS: &[&str] = &["id", "agent", "model"];

/// Only these columns are projected; credential, path, title, permission and
/// other session columns are never selected.
/// A `data` cell over the admission cell limit (8,388,608 bytes) is never
/// loaded: only its size is, and the row is quarantined by its coordinates.
const SELECT: &str = "select m.rowid as __telltale_rowid, m.id as id, m.session_id as session_id, \
     m.type as type, m.seq as seq, m.time_updated as time_updated, \
     case when octet_length(m.data) > 8388608 then null else m.data end as data, \
     octet_length(m.data) as __telltale_data_bytes, \
     s.agent as __telltale_session_agent, s.model as __telltale_session_model";

/// One projected row by rowid.
fn keyed_row() -> String {
    format!(
        "{SELECT} from session_message m left join session_v2 s on s.id = m.session_id \
         where m.rowid = ?1"
    )
}

/// The rows for the rowids `keys` selects, in the order it selects them, with
/// `stream_sqlite_rows`'s `remaining` contract. Only the keys are ordered and
/// limited: a page never sorts the payloads of rows it does not return (on a
/// large store without a `time_updated` index that would read the whole table
/// for every page), and no payload passes through an SQLite sorter, which
/// spills to a temporary file once it outgrows the page cache. That file
/// would copy source content to disk, and fails to open where SQLite resolves
/// no writable temporary directory (Windows without `TEMP` or `TMP`).
fn stream_keyed_rows<P: rusqlite::Params>(
    conn: &Connection,
    keys: &mut rusqlite::Statement<'_>,
    params: P,
    admission: &mut SqliteAdmission,
    remaining: Option<i64>,
    mut consume: impl FnMut(Value) -> Result<(), SourceReadError>,
) -> Result<usize, SourceReadError> {
    let keys = keys
        .query_map(params, |row| row.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut row = conn.prepare(&keyed_row())?;
    let mut delivered = 0usize;
    for key in keys {
        if remaining.is_some_and(|remaining| delivered as i64 >= remaining) {
            return Err(limit_error());
        }
        // The same snapshot selected the key, so its row is there.
        if stream_sqlite_rows(&mut row, [key], admission, None, &mut consume)? != 1 {
            return Err(part_read_error("missing keyed message row"));
        }
        delivered += 1;
    }
    Ok(delivered)
}
// The literal in `SELECT` is the admission cell limit.
const _: () = assert!(SQLITE_CELL_BYTES == 8_388_608);

/// Checked inside the caller's read snapshot. Only complete v2 tables are
/// read; legacy `message`/`part` tables beside them are ignored. A store
/// without both v2 tables and one missing a required column fail as
/// unsupported: nothing else is read in their place, and an older store never
/// reads as empty. The one exception is an unambiguous older store (see
/// [`is_retired_message_part_store`]), which fails as the retired format.
pub(super) fn require_session_message_schema(conn: &Connection) -> Result<(), SourceReadError> {
    if !(sqlite_table_exists(conn, "session_message")? && sqlite_table_exists(conn, "session_v2")?)
    {
        return Err(if is_retired_message_part_store(conn)? {
            SourceReadError::RetiredFormat(super::RETIRED_MESSAGE_PART.code)
        } else {
            SourceReadError::UnsupportedSchema
        });
    }
    require_columns(conn, "session_message", SESSION_MESSAGE_COLUMNS)?;
    require_columns(conn, "session_v2", SESSION_COLUMNS)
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

fn has_columns(conn: &Connection, table: &str, required: &[&str]) -> Result<bool, SourceReadError> {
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
    /// Ascending by `(time_updated, rowid)`: the order windows are cut in.
    /// Evaluation reorders admitted rows by source session and `seq`.
    pub(crate) records: Vec<OpenCodeSessionMessageRecord>,
    /// More rows matched than the row limit selected.
    pub(crate) truncated: bool,
    /// When truncated, the first unselected row's `time_updated`.
    pub(crate) next_time_updated: Option<i64>,
    /// See [`ordered_sessions`]; empty unless the caller asked for it.
    pub(crate) ordered_sessions: BTreeSet<String>,
    /// Of those, the ones whose transcript read does not reach them.
    pub(crate) unfound_sessions: BTreeSet<String>,
    /// See [`equal_sessions`].
    pub(crate) equal_sessions: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct OpenCodeSessionMessageRecord {
    pub(crate) source_id: Option<String>,
    pub(crate) session_id: Option<String>,
    pub(crate) seq: u64,
    /// The update coordinate this row was selected by.
    pub(crate) time_updated: i64,
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    /// The code of what the row is evaluated without.
    pub(crate) contained: Option<&'static str>,
    pub(crate) occurrence_time: Option<String>,
    pub(crate) body: OpenCodeSessionMessageBody,
}

#[derive(Clone, Debug)]
pub(crate) enum OpenCodeSessionMessageBody {
    User {
        text: Option<String>,
    },
    Assistant {
        /// `None` when `content` is not an array.
        content: Option<Vec<OpenCodeAssistantContent>>,
    },
    Shell(OpenCodeShell),
    /// A recognized message without canonical meaning in this adapter
    /// (agent/model/location switches, synthetic, system, skill, compaction, idle).
    Auxiliary(RecordKind),
    Unsupported,
    /// A row whose `data` cell exceeds the admission cell limit; it was not
    /// read. The kind comes from the `type` column alone.
    Oversized(RecordKind),
}

#[derive(Clone, Debug)]
pub(crate) enum OpenCodeAssistantContent {
    Text(Option<String>),
    /// Recognized; raw reasoning is not retained.
    Reasoning,
    Tool(OpenCodeAssistantTool),
    Unsupported,
}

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
    pub(crate) malformed: bool,
    /// The input has a type its status does not allow; the rest is as expected.
    pub(crate) invalid_input: bool,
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
    pub(crate) malformed: bool,
}

/// One source-reported tool call within a native unit, for accounting only.
pub(crate) struct OpenCodeToolAccounting<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) timestamp: Option<&'a str>,
    /// Request-side strings only (tool input, user shell command); returned
    /// results, errors and output are not activity.
    pub(crate) contribution_strings: Vec<String>,
}

pub(crate) const SHELL_TOOL_NAME: &str = "shell";

impl OpenCodeSessionMessageRecord {
    /// Classification of this native unit: one row, plus each tool call it holds
    /// and each terminal outcome reported in the same entry.
    pub(crate) fn accounting_kinds(&self) -> Vec<RecordKind> {
        match &self.body {
            OpenCodeSessionMessageBody::User { .. } => vec![RecordKind::UserMessage],
            OpenCodeSessionMessageBody::Assistant { content } => {
                let mut kinds = vec![RecordKind::AssistantMessage];
                for tool in assistant_tools(content.as_deref()) {
                    kinds.push(RecordKind::ToolCall);
                    if tool.status.is_terminal() {
                        kinds.push(RecordKind::ToolResult);
                    }
                }
                kinds
            }
            OpenCodeSessionMessageBody::Shell(shell) => {
                let mut kinds = vec![RecordKind::ToolCall];
                if shell.is_terminal() {
                    kinds.push(RecordKind::ToolResult);
                }
                kinds
            }
            OpenCodeSessionMessageBody::Auxiliary(kind)
            | OpenCodeSessionMessageBody::Oversized(kind) => vec![*kind],
            OpenCodeSessionMessageBody::Unsupported => vec![RecordKind::Other],
        }
    }

    pub(crate) fn tool_accounting(&self) -> Vec<OpenCodeToolAccounting<'_>> {
        match &self.body {
            OpenCodeSessionMessageBody::Assistant { content } => {
                assistant_tools(content.as_deref())
                    .map(|tool| OpenCodeToolAccounting {
                        name: tool.name.as_deref(),
                        timestamp: tool.created.as_deref(),
                        contribution_strings: tool
                            .input
                            .iter()
                            .flat_map(collect_string_values)
                            .collect(),
                    })
                    .collect()
            }
            OpenCodeSessionMessageBody::Shell(shell) => vec![OpenCodeToolAccounting {
                name: Some(SHELL_TOOL_NAME),
                timestamp: shell.created.as_deref(),
                contribution_strings: shell.command.iter().cloned().collect(),
            }],
            _ => Vec::new(),
        }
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
}

fn assistant_tools(
    content: Option<&[OpenCodeAssistantContent]>,
) -> impl Iterator<Item = &OpenCodeAssistantTool> {
    content
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| match entry {
            OpenCodeAssistantContent::Tool(tool) => Some(tool),
            _ => None,
        })
}

pub(super) fn extract_session_messages(
    conn: &Connection,
    options: OpenCodeSqliteReadOptions,
    admission: &mut SqliteAdmission,
) -> Result<OpenCodeSessionMessageExtraction, SourceReadError> {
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
            .is_some();
        if !reaches_high_water {
            return Err(SourceReadError::ResumeRegressed);
        }
    }
    let limit = options.message_limit.max(1);
    let (records, truncated, next_time_updated) = match options.message_min_time_updated {
        Some(min_time_updated) => extract_incremental_messages(
            conn,
            min_time_updated,
            limit,
            crate::acquisition::SQLITE_PART_LIMIT,
            admission,
            window_read_bytes(options.message_window_bytes),
        )?,
        None => extract_bootstrap_messages(conn, limit, admission)?,
    };
    Ok(OpenCodeSessionMessageExtraction {
        truncated,
        next_time_updated,
        ordered_sessions: BTreeSet::new(),
        unfound_sessions: BTreeSet::new(),
        equal_sessions: equal_sessions(conn, &records)?,
        records,
    })
}

/// Session ids anywhere in the store that are reported as the same session as
/// one of `records` stored in another form: the id stored as reported, if there
/// is one, and up to two others, which decide whether the stored one is
/// ambiguous. A session stored under the id it is reported by needs no lookup,
/// so a store of ordinary ids pays nothing.
fn equal_sessions(
    conn: &Connection,
    records: &[OpenCodeSessionMessageRecord],
) -> Result<BTreeSet<String>, SourceReadError> {
    let reported = |stored: &str| {
        CorrelationId::source_reported(stored)
            .ok()
            .map(|id| id.value().to_owned())
    };
    let mut others = records
        .iter()
        .filter_map(|record| record.session_id.as_deref())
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

/// Selected rows in update order, whether the row limit cut the selection,
/// and then the first unselected row's `time_updated`.
type Selected = (Vec<OpenCodeSessionMessageRecord>, bool, Option<i64>);

fn extract_bootstrap_messages(
    conn: &Connection,
    limit: i64,
    admission: &mut SqliteAdmission,
) -> Result<Selected, SourceReadError> {
    let mut keys = conn.prepare(
        "select key from (select rowid as key, time_updated from session_message \
           order by time_updated desc, rowid desc limit ?1) \
         order by time_updated, key",
    )?;
    let mut records = Vec::new();
    stream_keyed_rows(conn, &mut keys, [limit], admission, None, |value| {
        records.push(decode_row(value)?);
        Ok(())
    })?;
    // Bootstrap samples the newest rows by design; it is not a cut backlog.
    Ok((records, false, None))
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

pub(super) fn extract_incremental_messages(
    conn: &Connection,
    min_time_updated: i64,
    limit: i64,
    page_size: i64,
    admission: &mut SqliteAdmission,
    read_bytes: usize,
) -> Result<Selected, SourceReadError> {
    limit
        .checked_add(1)
        .ok_or_else(|| part_read_error("message limit overflow"))?;
    let mut keys = conn.prepare(
        "select rowid as key from session_message where time_updated >= ?1 \
           and (?2 is null or (time_updated, rowid) > (?2, ?3)) \
         order by time_updated, rowid limit ?4",
    )?;
    let mut records = Vec::new();
    let mut remaining = limit;
    let mut after: Option<(i64, i64)> = None;
    let mut read = 0usize;
    let mut full = false;
    loop {
        let query_limit = page_size.min(remaining + 1);
        let delivered = stream_keyed_rows(
            conn,
            &mut keys,
            rusqlite::params![
                min_time_updated,
                after.map(|key| key.0),
                after.map(|key| key.1),
                query_limit,
            ],
            admission,
            Some(remaining),
            |value| {
                let key = continuation_key(&value)?;
                if key.0 < min_time_updated || after.is_some_and(|previous| key <= previous) {
                    return Err(part_read_error("invalid message continuation order"));
                }
                // The first row is always taken, so every read advances.
                let bytes = value
                    .get("data")
                    .and_then(Value::as_str)
                    .map_or(0, str::len);
                // A reduced evaluation target cannot divide the first
                // timestamp group: the cursor has no within-group coordinate.
                // Keep that group readable up to the unchanged production
                // read budget, so evaluation can quarantine it if necessary.
                let first_group =
                    records
                        .first()
                        .is_some_and(|record: &OpenCodeSessionMessageRecord| {
                            record.time_updated == key.0
                        });
                if !records.is_empty()
                    && read.saturating_add(bytes) > read_bytes
                    && (!first_group || read.saturating_add(bytes) > window_read_bytes(None))
                {
                    full = true;
                    return Err(limit_error());
                }
                read += bytes;
                records.push(decode_row(value)?);
                remaining -= 1;
                after = Some(key);
                Ok(())
            },
        );
        let delivered = match delivered {
            // The row cap fires before a lookahead row is admitted, and the
            // read budget before a row that would exceed it: more rows exist,
            // and the caller rolls to the next window.
            Err(SourceReadError::Bounded(crate::source_read::BoundedReadError::LimitExceeded))
                if remaining == 0 || full =>
            {
                // Only the next coordinate, never its payload: it tells the
                // caller whether the cut splits a `time_updated` group.
                let (time, rowid) = after.expect("a full selection has a last row");
                let next = conn.query_row(
                    "select time_updated from session_message \
                     where (time_updated, rowid) > (?1, ?2) \
                     order by time_updated, rowid limit 1",
                    [time, rowid],
                    |row| row.get::<_, i64>(0),
                )?;
                return Ok((records, true, Some(next)));
            }
            other => other?,
        };
        let exhausted = delivered
            < usize::try_from(query_limit)
                .map_err(|_| part_read_error("message page limit overflow"))?;
        if exhausted {
            return Ok((records, false, None));
        }
        #[cfg(test)]
        super::native::run_incremental_page_callback();
    }
}

/// Integer `(time_updated, rowid)`; anything else rejects the whole source.
fn continuation_key(value: &Value) -> Result<(i64, i64), SourceReadError> {
    Ok((
        value
            .get("time_updated")
            .and_then(Value::as_i64)
            .ok_or_else(|| part_read_error("invalid message continuation time"))?,
        value
            .get("__telltale_rowid")
            .and_then(Value::as_i64)
            .ok_or_else(|| part_read_error("invalid message continuation rowid"))?,
    ))
}

fn decode_row(row: Value) -> Result<OpenCodeSessionMessageRecord, SourceReadError> {
    let Value::Object(mut row) = row else {
        return Err(invalid_message());
    };
    let kind = match row.remove("type") {
        Some(Value::String(kind)) => kind,
        _ => return Err(invalid_message()),
    };
    let time_updated = row
        .get("time_updated")
        .and_then(Value::as_i64)
        .ok_or_else(|| part_read_error("invalid message continuation time"))?;
    let seq = row
        .get("seq")
        .and_then(Value::as_i64)
        .and_then(|seq| u64::try_from(seq).ok())
        .ok_or_else(|| part_read_error("invalid session message sequence"))?;
    let data = match row.remove("data") {
        Some(Value::String(data)) => match serde_json::from_str::<Value>(&data) {
            Ok(Value::Object(data)) => data,
            _ => return Err(invalid_message()),
        },
        Some(Value::Null)
            if row
                .get("__telltale_data_bytes")
                .and_then(Value::as_u64)
                .is_some_and(|bytes| bytes > SQLITE_CELL_BYTES as u64) =>
        {
            let kind = match kind.as_str() {
                "user" => RecordKind::UserMessage,
                "assistant" => RecordKind::AssistantMessage,
                "shell" => RecordKind::ToolCall,
                _ => RecordKind::Other,
            };
            let mut containment = Containment::default();
            let (session_id, attestation) = attestation(&row, &Map::new(), &mut containment);
            let mut source_id = non_empty_string(row.get("id"));
            containment.record_id(&mut source_id);
            return Ok(OpenCodeSessionMessageRecord {
                source_id,
                session_id,
                seq,
                time_updated,
                attestation,
                contained: containment.code(),
                occurrence_time: None,
                body: OpenCodeSessionMessageBody::Oversized(kind),
            });
        }
        _ => return Err(invalid_message()),
    };
    // OpenCode strips `id` and `type` before storing `data`; a copy there would
    // make the required identity or variant ambiguous.
    if data.contains_key("id") || data.contains_key("type") {
        return Err(part_read_error("ambiguous session message identity"));
    }
    let mut containment = Containment::default();
    let (session_id, attestation) = attestation(&row, &data, &mut containment);
    let mut source_id = non_empty_string(row.get("id"));
    containment.required_record_id(&mut source_id);
    let occurrence_time = data
        .get("time")
        .and_then(|time| source_time_field(time.get("created"), "created"));
    let mut body = match kind.as_str() {
        "user" => OpenCodeSessionMessageBody::User {
            text: data
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        "assistant" => OpenCodeSessionMessageBody::Assistant {
            content: data
                .get("content")
                .and_then(Value::as_array)
                .map(|content| content.iter().map(decode_content).collect()),
        },
        "shell" => OpenCodeSessionMessageBody::Shell(decode_shell(&data)),
        "agent-switched" | "model-switched" | "location-switched" => {
            OpenCodeSessionMessageBody::Auxiliary(RecordKind::SessionMeta)
        }
        "synthetic" | "system" | "skill" | "compaction" | "idle" => {
            OpenCodeSessionMessageBody::Auxiliary(RecordKind::Other)
        }
        _ => OpenCodeSessionMessageBody::Unsupported,
    };
    match &mut body {
        OpenCodeSessionMessageBody::Assistant { content } => {
            for entry in content.iter_mut().flatten() {
                if let OpenCodeAssistantContent::Tool(tool) = entry {
                    containment.call_id(&mut tool.id);
                    containment.tool_name(&mut tool.name);
                    containment.names(&mut tool.input);
                    containment.names(&mut tool.result);
                }
            }
        }
        OpenCodeSessionMessageBody::Shell(shell) => {
            containment.optional_call_id(&mut shell.shell_id);
        }
        _ => {}
    }
    Ok(OpenCodeSessionMessageRecord {
        source_id,
        session_id,
        seq,
        time_updated,
        attestation,
        contained: containment.code(),
        occurrence_time,
        body,
    })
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

/// Session ownership comes only from the `session_id` column. Agent, model and
/// provider come from the message and the joined session row; contradictions
/// stay ambiguous instead of being resolved by precedence.
fn attestation(
    row: &Map<String, Value>,
    data: &Map<String, Value>,
    containment: &mut Containment,
) -> (Option<String>, Result<SessionMetadata, AcquisitionError>) {
    match containment.session(row.get("session_id")) {
        Ok(session) => (session, metadata(row, data, containment)),
        Err(error) => (None, Err(error)),
    }
}

fn metadata(
    row: &Map<String, Value>,
    data: &Map<String, Value>,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    let mut metadata = SessionMetadata::default();
    let agent = serde_json::json!({ "agent": data.get("agent") });
    metadata.merge(&agent_model_metadata(
        &agent,
        data.get("model"),
        containment,
    )?);
    let session_model = match row.get("__telltale_session_model") {
        Some(Value::String(model)) => serde_json::from_str::<Value>(model).ok(),
        None | Some(Value::Null) => Some(Value::Null),
        Some(_) => None,
    };
    if session_model.is_none() {
        containment.malformed_metadata()?;
    }
    let session = serde_json::json!({ "agent": row.get("__telltale_session_agent") });
    metadata.merge(&agent_model_metadata(
        &session,
        session_model.as_ref(),
        containment,
    )?);
    Ok(metadata)
}

fn agent_model_metadata(
    agent: &Value,
    model: Option<&Value>,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    let mut metadata = containment.metadata(agent, &["agent"], &[], &[])?;
    match model {
        None | Some(Value::Null) => {}
        Some(model @ Value::Object(_)) => {
            metadata.merge(&containment.metadata(model, &[], &["id"], &["providerID"])?);
        }
        Some(_) => containment.malformed_metadata()?,
    }
    Ok(metadata)
}

fn decode_content(entry: &Value) -> OpenCodeAssistantContent {
    match entry.get("type").and_then(Value::as_str) {
        Some("text") => OpenCodeAssistantContent::Text(
            entry
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        ),
        Some("reasoning") => OpenCodeAssistantContent::Reasoning,
        Some("tool") => OpenCodeAssistantContent::Tool(decode_tool(entry)),
        _ => OpenCodeAssistantContent::Unsupported,
    }
}

fn decode_tool(entry: &Value) -> OpenCodeAssistantTool {
    let mut malformed = false;
    let executed = match entry.get("executed") {
        None => None,
        Some(Value::Bool(executed)) => Some(*executed),
        Some(_) => {
            malformed = true;
            None
        }
    };
    let state = entry.get("state").and_then(Value::as_object);
    malformed |= state.is_none();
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
    let result = match status {
        OpenCodeToolStatus::Completed => match state.and_then(|state| state.get("content")) {
            Some(Value::Array(content)) if !content.is_empty() => {
                Some(completed_result(content, &mut facts))
            }
            _ => {
                malformed = true;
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
                malformed = true;
                None
            }
        },
        _ => None,
    };
    let time = entry.get("time");
    malformed |= time.is_some_and(|time| !time.is_object());
    let time_field = |key: &str| time.and_then(|time| source_time_field(time.get(key), key));
    let name = non_empty_string(entry.get("name"));
    let shell_settlement = match (status, name.as_deref()) {
        (OpenCodeToolStatus::Completed, Some(SHELL_TOOL_NAME)) => {
            state.and_then(|state| shell_settlement(state.get("metadata")?))
        }
        _ => None,
    };
    OpenCodeAssistantTool {
        id: non_empty_string(entry.get("id")),
        name,
        executed,
        status,
        input,
        result,
        result_facts: (facts != OpenCodeToolResultFacts::default()).then(|| Box::new(facts)),
        created: time_field("created"),
        ran: time_field("ran"),
        completed: time_field("completed"),
        shell_settlement,
        malformed,
        invalid_input,
    }
}

fn completed_result(content: &[Value], facts: &mut OpenCodeToolResultFacts) -> Value {
    let texts = content
        .iter()
        .map(
            |part| match (part.get("type").and_then(Value::as_str), part.get("text")) {
                (Some("text"), Some(Value::String(text))) => Some(text.as_str()),
                _ => None,
            },
        )
        .collect::<Option<Vec<_>>>();
    if let Some(texts) = texts {
        return Value::String(texts.join("\n\n"));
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

fn decode_shell(data: &Map<String, Value>) -> OpenCodeShell {
    let mut malformed = false;
    let status = match data.get("status").and_then(Value::as_str) {
        Some("running") => OpenCodeShellStatus::Running,
        Some("exited") => OpenCodeShellStatus::Exited,
        Some("timeout") => OpenCodeShellStatus::Timeout,
        Some("killed") => OpenCodeShellStatus::Killed,
        Some(_) => OpenCodeShellStatus::Unsupported,
        None => {
            malformed = true;
            OpenCodeShellStatus::Unsupported
        }
    };
    let command = data
        .get("command")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    malformed |= command.is_none();
    let exit = match data.get("exit") {
        None => None,
        Some(exit) => {
            let code = exit.as_i64();
            malformed |= code.is_none();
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
            malformed |= text.is_none();
            text
        }
    };
    let time = data.get("time");
    malformed |= time.is_some_and(|time| !time.is_object());
    let time_field = |key: &str| time.and_then(|time| source_time_field(time.get(key), key));
    OpenCodeShell {
        shell_id: non_empty_string(data.get("shellID")),
        command,
        status,
        exit,
        output,
        created: time_field("created"),
        completed: time_field("completed"),
        malformed,
    }
}

/// One window of a session's rows for a transcript read.
#[derive(Debug)]
pub(crate) struct SessionTranscriptRows {
    /// Ascending by `seq`.
    pub(crate) records: Vec<OpenCodeSessionMessageRecord>,
    /// Rows of the session follow the last record.
    pub(crate) more: bool,
    /// Stored `data` bytes the window loaded.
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
pub(super) fn ordered_sessions(
    conn: &Connection,
    records: &[OpenCodeSessionMessageRecord],
    budget: &TranscriptOrderBudget,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut ordered = BTreeSet::new();
    let Ok(Some(index)) = unique_seq_index(conn) else {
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
        .iter()
        .filter_map(|record| record.session_id.as_deref())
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
        if !conflicting {
            ordered.insert(session.to_owned());
        }
    }
    // The reader's own bounds, not `budget`: charging that would change what is ordered.
    let unfound = unfound_by_hash(conn, ordered.iter().map(String::as_str), SESSION_SCAN);
    (ordered, unfound)
}

/// A unique index over exactly `(session_id, seq)` of every message row, which
/// compares both by their bytes as the transcript's queries do. With another
/// collation on either side it would tell apart ids the reader takes as one,
/// and SQLite would walk all of it to find a session.
fn unique_seq_index(conn: &Connection) -> rusqlite::Result<Option<String>> {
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
    for name in names {
        let keys = keys
            .query_map([&name], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if keys == ["session_id BINARY", "seq BINARY"] {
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
/// `more`). The store is opened read-only by name, refusing a link at the
/// final component.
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
    require_session_message_schema(&snapshot)?;
    let transcript = session_transcript_rows(
        &snapshot,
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
    let mut row = conn.prepare(&keyed_row())?;
    let mut admission = SqliteAdmission::default();
    for (key, _) in keyed.into_iter().take(limit) {
        let mut over_budget = false;
        let delivered = stream_sqlite_rows(&mut row, [key], &mut admission, None, |value| {
            let bytes = value
                .get("data")
                .and_then(Value::as_str)
                .map_or(0, str::len);
            let cap = if rows.records.is_empty() {
                read_bytes
            } else {
                read_bytes.min(window_bytes)
            };
            if rows.bytes.saturating_add(bytes) > cap {
                over_budget = true;
                return Ok(());
            }
            rows.bytes += bytes;
            rows.records.push(decode_row(value)?);
            Ok(())
        })?;
        if delivered != 1 {
            return Err(part_read_error("missing keyed message row"));
        }
        if over_budget {
            rows.more = true;
            break;
        }
    }
    Ok(SessionTranscript::Rows(rows))
}
