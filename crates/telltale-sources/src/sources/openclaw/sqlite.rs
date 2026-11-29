//! Crate-private reader for the OpenClaw agent store,
//! `agents/<agentId>/agent/openclaw-agent.sqlite` (default from v2026.8.1).
//!
//! At v2026.10.2 (b8952d47) `transcript_events` holds one transcript entry
//! per `(session_id, seq)` row (`src/state/openclaw-agent-schema.sql`). An
//! entry is a Pi session entry (`src/config/sessions/session-entry-codec.ts`):
//! a `session` header, `message` entries with `user`, `assistant`,
//! `toolResult`, `bashExecution` or `custom` messages, and session-state
//! entries, so the rows are read with Pi's entry extraction under the OpenClaw
//! adapter identity and tool table. The `session_id` column is the
//! source-reported owner of each row; a header naming another session is
//! conflicting ownership.
//!
//! Rows of 1 KiB or more may be stored as a zstd frame in `event_zstd`
//! (`src/config/sessions/transcript-payload.ts`). This reader does not decode
//! zstd: such a row is quarantined by coordinates as `compressed_native_cell`
//! and never read. A row whose `event_json` exceeds the production record
//! bound is quarantined as `oversized_native_cell` without being loaded.
//!
//! The store is opened read-only and read in one snapshot. Every scan read is
//! a full read: the shared scan state deduplicates repeated events. A
//! transcript read ([`read_session_transcript`]) reads one session in `seq`
//! order, one window per snapshot.

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use telltale_schema::source::Source;

use crate::acquisition::QuarantinedUnit;
use crate::source_read::SourceReadError;
use crate::source_read::{
    PRODUCTION_NATIVE_UNITS, PRODUCTION_RECORD_BYTES, PRODUCTION_SOURCE_BYTES,
};
use crate::sources::pi::canonical::PiEntryAdapter;
use crate::sources::pi::native::{PiNativeRecord, pi_native_records};

pub(crate) const SOURCE_ID: &str = "openclaw.sqlite";

/// Entry types OpenClaw adds to Pi's session state
/// (`session-entry-codec.ts`): a `reset` boundary and an opaque `leaf`
/// navigation entry.
pub(crate) const ADAPTER: PiEntryAdapter = PiEntryAdapter {
    adapter_type: "openclaw",
    source_id: SOURCE_ID,
    tools: super::tools::TOOLS,
    metadata_entry_types: &["reset", "leaf"],
};

pub(crate) struct OpenClawSqliteRead {
    pub(crate) records: Vec<PiNativeRecord>,
    /// Bytes of `event_json` read, which scale the source's bounds.
    pub(crate) bytes: usize,
    /// Rows that were not read, by coordinates.
    pub(crate) quarantined: Vec<QuarantinedUnit>,
}

struct Row {
    session_id: String,
    event: Option<Value>,
    code: Option<&'static str>,
}

pub(crate) fn extract_openclaw_sqlite_records(
    source: &Source,
) -> Result<OpenClawSqliteRead, SourceReadError> {
    // Opened like the OpenCode scan reader: discovery has already resolved
    // the path without following links. SQLITE_OPEN_NOFOLLOW would also
    // refuse a symlink anywhere in the path (such as macOS /var).
    let mut connection =
        Connection::open_with_flags(&source.path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(std::time::Duration::from_millis(5000))?;
    let snapshot = connection.transaction()?;
    let rows = read_rows(&snapshot, source)?;
    snapshot.commit()?;

    let mut read = OpenClawSqliteRead {
        records: Vec::new(),
        bytes: 0,
        quarantined: Vec::new(),
    };
    let mut sequence = 0u64;
    let mut index = 0;
    while index < rows.0.len() {
        let session_id = rows.0[index].session_id.clone();
        let end = rows.0[index..]
            .iter()
            .position(|row| row.session_id != session_id)
            .map_or(rows.0.len(), |offset| index + offset);
        let mut values = Vec::new();
        let mut first = sequence;
        for row in &rows.0[index..end] {
            match (&row.event, row.code) {
                (Some(event), None) => values.push(event.clone()),
                (_, Some(code)) => {
                    // A gap ends one run of entries: the entries around it keep
                    // their own store-wide sequence numbers.
                    read.records.extend(pi_native_records(
                        source,
                        std::mem::take(&mut values),
                        Some(&session_id),
                        first,
                    )?);
                    read.quarantined.push(QuarantinedUnit {
                        session_id: Some(session_id.clone()),
                        native_id: String::new(),
                        source_sequence: sequence,
                        code,
                        bound: None,
                    });
                    first = sequence + 1;
                }
                (None, None) => unreachable!("a row is read or quarantined"),
            }
            sequence += 1;
        }
        read.records
            .extend(pi_native_records(source, values, Some(&session_id), first)?);
        index = end;
    }
    read.bytes = rows.1;
    Ok(read)
}

fn check_columns(snapshot: &Connection) -> Result<(), SourceReadError> {
    let columns = {
        let mut statement =
            snapshot.prepare("SELECT name FROM pragma_table_info('transcript_events')")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    if ["session_id", "seq", "event_json", "event_zstd"]
        .iter()
        .all(|column| columns.iter().any(|name| name == column))
    {
        Ok(())
    } else {
        Err(SourceReadError::UnsupportedSchema)
    }
}

fn read_rows(snapshot: &Connection, source: &Source) -> Result<(Vec<Row>, usize), SourceReadError> {
    check_columns(snapshot)?;

    let record_bytes = i64::try_from(PRODUCTION_RECORD_BYTES).unwrap_or(i64::MAX);
    let mut statement = snapshot.prepare(
        "SELECT session_id, \
                CASE WHEN length(CAST(event_json AS BLOB)) <= ?1 THEN event_json END, \
                event_json IS NOT NULL, event_zstd IS NOT NULL \
         FROM transcript_events ORDER BY session_id, seq",
    )?;
    let mut query = statement.query([record_bytes])?;
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = query.next()? {
        let session_id: String = row.get(0)?;
        let text: Option<String> = row.get(1)?;
        let has_json: bool = row.get(2)?;
        let has_zstd: bool = row.get(3)?;
        let (event, code) = match (text, has_json, has_zstd) {
            (Some(text), true, _) => {
                bytes = bytes
                    .checked_add(text.len())
                    .filter(|total| *total <= PRODUCTION_SOURCE_BYTES)
                    .ok_or_else(limit_error)?;
                (Some(serde_json::from_str::<Value>(&text)?), None)
            }
            (None, true, _) => (None, Some("oversized_native_cell")),
            (_, false, true) => (None, Some("compressed_native_cell")),
            (_, false, false) => {
                return Err(SourceReadError::SchemaDrift {
                    client: source.client,
                    source_id: source.source_id.clone(),
                    detail: "transcript event row has neither event_json nor event_zstd",
                });
            }
        };
        let units = telltale_schema::observation::SourceScale::for_source_bytes(bytes)
            .apply(PRODUCTION_NATIVE_UNITS);
        if rows.len() >= units {
            return Err(limit_error());
        }
        rows.push(Row {
            session_id,
            event,
            code,
        });
    }
    Ok((rows, bytes))
}

fn limit_error() -> SourceReadError {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "production SQLite admission limit exceeded",
    )
    .into()
}

/// One store row of a transcript window: its entry, or the quarantine code
/// of a row that was not read.
pub(crate) struct TranscriptRow {
    pub(crate) seq: u64,
    pub(crate) entry: Result<PiNativeRecord, &'static str>,
}

/// One window of a session's rows for a transcript read.
pub(crate) struct TranscriptWindow {
    /// The stored session id the rows belong to; `None` when the store holds
    /// no such session.
    pub(crate) session_id: Option<String>,
    /// Ascending by `seq`.
    pub(crate) rows: Vec<TranscriptRow>,
    /// Rows of the session follow the last row.
    pub(crate) more: bool,
    /// `event_json` bytes the window loaded.
    pub(crate) bytes: usize,
}

pub(crate) enum SessionTranscript {
    Rows(TranscriptWindow),
    /// A row of the session has no non-negative integer `seq`, or two share
    /// one.
    Unordered,
}

/// Up to `limit` rows of the session whose terminal id is `session`, from
/// `seq >= from_seq` in `seq` order, in one read snapshot. An `event_json`
/// is loaded while it fits `read_bytes`, and after the first row also
/// `window_bytes`; a first row over `read_bytes` is not loaded (no rows, and
/// `more`). Compressed and oversized rows are kept in place as quarantined,
/// loading nothing. `source.path` must be resolved: the store is opened
/// read-only by name, refusing a link in any component.
pub(crate) fn read_session_transcript(
    source: &Source,
    session: &str,
    from_seq: u64,
    limit: usize,
    read_bytes: usize,
    window_bytes: usize,
) -> Result<SessionTranscript, SourceReadError> {
    let mut connection = Connection::open_with_flags(
        &source.path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(std::time::Duration::from_millis(5000))?;
    let snapshot = connection.transaction()?;
    check_columns(&snapshot)?;
    let transcript = session_window(
        &snapshot,
        source,
        session,
        from_seq,
        limit,
        read_bytes,
        window_bytes,
    )?;
    snapshot.commit()?;
    Ok(transcript)
}

const SESSION_EXACT: &str = "SELECT 1 FROM transcript_events WHERE session_id = ?1 LIMIT 1";
/// The `(session_id, seq)` primary key orders ids, so grouping by them walks
/// that index and needs no temporary sort.
const SESSION_SCAN: &str = "SELECT CASE WHEN octet_length(session_id) > ?1 THEN NULL ELSE session_id END, \
            octet_length(session_id) \
     FROM transcript_events WHERE typeof(session_id) = 'text' \
     GROUP BY session_id LIMIT ?2";

fn session_window(
    snapshot: &Connection,
    source: &Source,
    session: &str,
    from_seq: u64,
    limit: usize,
    read_bytes: usize,
    window_bytes: usize,
) -> Result<SessionTranscript, SourceReadError> {
    let mut window = TranscriptWindow {
        session_id: None,
        rows: Vec::new(),
        more: false,
        bytes: 0,
    };
    let Some(stored) = crate::sources::opencode::session_message::stored_session_id(
        snapshot,
        session,
        SESSION_EXACT,
        SESSION_SCAN,
    )?
    else {
        return Ok(SessionTranscript::Rows(window));
    };
    let unordered = snapshot
        .query_row(
            "SELECT 1 FROM transcript_events WHERE session_id = ?1 \
             AND (typeof(seq) != 'integer' OR seq < 0) LIMIT 1",
            [&stored],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if unordered {
        return Ok(SessionTranscript::Unordered);
    }
    window.session_id = Some(stored.clone());
    let Ok(from) = i64::try_from(from_seq) else {
        return Ok(SessionTranscript::Rows(window));
    };
    // A row over the read budget is left in SQLite: only its length is read.
    let load = i64::try_from(PRODUCTION_RECORD_BYTES.min(read_bytes)).unwrap_or(i64::MAX);
    let lookahead = i64::try_from(limit.saturating_add(1)).map_err(|_| limit_error())?;
    let mut statement = snapshot.prepare(
        "SELECT seq, length(CAST(event_json AS BLOB)), \
                CASE WHEN length(CAST(event_json AS BLOB)) <= ?3 THEN event_json END, \
                event_zstd IS NOT NULL \
         FROM transcript_events WHERE session_id = ?1 AND seq >= ?2 ORDER BY seq LIMIT ?4",
    )?;
    let mut query = statement.query(rusqlite::params![stored, from, load, lookahead])?;
    let mut previous = None;
    while let Some(row) = query.next()? {
        let seq: i64 = row.get(0)?;
        if previous == Some(seq) {
            return Ok(SessionTranscript::Unordered);
        }
        previous = Some(seq);
        if window.rows.len() == limit {
            window.more = true;
            break;
        }
        let seq = u64::try_from(seq).map_err(|_| limit_error())?;
        let length: Option<i64> = row.get(1)?;
        let text: Option<String> = row.get(2)?;
        let compressed: bool = row.get(3)?;
        let cap = if window.rows.is_empty() {
            read_bytes
        } else {
            read_bytes.min(window_bytes)
        };
        let entry = match (
            length.map(|length| usize::try_from(length).unwrap_or(usize::MAX)),
            text,
        ) {
            (Some(length), _) if length > PRODUCTION_RECORD_BYTES => Err("oversized_native_cell"),
            (Some(length), _) if window.bytes.saturating_add(length) > cap => {
                window.more = true;
                break;
            }
            (Some(_), Some(text)) => {
                window.bytes += text.len();
                let value = serde_json::from_str::<Value>(&text)?;
                let mut records = pi_native_records(source, vec![value], Some(&stored), seq)?;
                Ok(records.pop().expect("one entry maps to one record"))
            }
            // Not reached: a length within the budget is within `load`.
            (Some(_), None) => return Err(limit_error()),
            (None, _) if compressed => Err("compressed_native_cell"),
            (None, _) => {
                return Err(SourceReadError::SchemaDrift {
                    client: source.client,
                    source_id: source.source_id.clone(),
                    detail: "transcript event row has neither event_json nor event_zstd",
                });
            }
        };
        window.rows.push(TranscriptRow { seq, entry });
    }
    Ok(SessionTranscript::Rows(window))
}

/// A synthetic agent store with the pinned `transcript_events` columns and
/// the given `(session_id, seq, event)` rows. A string event is stored as a
/// zstd placeholder blob instead of `event_json`.
#[cfg(test)]
pub(crate) fn fixture(rows: &[(&str, i64, Value)]) -> (tempfile::TempDir, Source) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("openclaw-agent.sqlite");
    let connection = Connection::open(&path).expect("fixture store");
    connection
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             event_utf8_bytes INTEGER, navigation_json TEXT, PRIMARY KEY (session_id, seq)) STRICT;",
        )
        .expect("fixture schema");
    for (session_id, seq, event) in rows {
        let (json, zstd) = match event {
            Value::String(placeholder) => (None, Some(placeholder.as_bytes().to_vec())),
            event => (Some(event.to_string()), None),
        };
        connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at, event_zstd) \
                 VALUES (?1, ?2, ?3, 0, ?4)",
                rusqlite::params![session_id, seq, json, zstd],
            )
            .expect("fixture row");
    }
    drop(connection);
    let source = Source {
        client: telltale_schema::clients::ClientId::OpenClaw,
        kind: telltale_schema::clients::SourceKind::Sqlite,
        source_id: SOURCE_ID.to_owned(),
        path,
    };
    (directory, source)
}

#[cfg(test)]
mod tests;
