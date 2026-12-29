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
//! conflicting ownership, which leaves out that session and no other.
//!
//! Rows of 1 KiB to 4 MiB may be stored as a zstd frame in `event_zstd`
//! (`src/config/sessions/transcript-payload.ts`). Such a frame is decoded
//! under the same production record bound as `event_json`
//! ([`DECODED_EVENT_BYTES`]) and the decoded entry is read like an
//! `event_json` one. A row is quarantined by coordinates without being read
//! when its `event_json`, its stored frame or the frame's declared window,
//! content size or decoded bytes exceed that bound (`oversized_native_cell`),
//! when the frame is corrupt, truncated or fails its checksum
//! (`invalid_compressed_cell`), or when it names a dictionary, which this
//! reader does not have (`compressed_native_cell`).
//!
//! The store is opened read-only and read in one snapshot. Every scan read is
//! a full read: the shared scan state deduplicates repeated events. A
//! transcript read ([`read_session_transcript`]) reads one session in `seq`
//! order, one window per snapshot.

use rusqlite::{Connection, OpenFlags, OptionalExtension, types::ValueRef};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::CorrelationId;
use telltale_schema::source::Source;

use crate::acquisition::containment::own_session_marker;
use crate::acquisition::opened::Store;
use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{QuarantinedUnit, RetainedBound, stated_session};
use crate::compression::{ZstdError, decode_zstd_metered};
use crate::source_read::{
    PRODUCTION_NATIVE_UNITS, PRODUCTION_RECORD_BYTES, PRODUCTION_SOURCE_BYTES, SourceReadError,
    limit_error,
};
use crate::sources::pi::canonical::PiEntryAdapter;
use crate::sources::pi::native::{PiNativeRecord, pi_native_records, pi_ownership};
use crate::sources::sqlite_session::{
    commit_with, compares_bytes, is_reported_as_stored, stored_session_id, unfound_by_hash,
};

/// Entry types OpenClaw adds to Pi's session state
/// (`session-entry-codec.ts`): a `reset` boundary and an opaque `leaf`
/// navigation entry.
pub(crate) const ADAPTER: PiEntryAdapter = PiEntryAdapter {
    identity: NativeSource::OPENCLAW_SQLITE,
    tools: super::tools::TOOLS,
    metadata_entry_types: &["reset", "leaf"],
};

/// The most bytes an `event_zstd` frame is stored in or decodes to: the
/// production record bound an `event_json` cell is loaded under, so a
/// compressed entry is read exactly when the same entry stored as text is.
pub(crate) const DECODED_EVENT_BYTES: usize = PRODUCTION_RECORD_BYTES;

const OVERSIZED: &str = "oversized_native_cell";
const INVALID_COMPRESSED: &str = "invalid_compressed_cell";
const UNDECODABLE: &str = "compressed_native_cell";

/// The entry bytes of an `event_zstd` frame, or the quarantine code of a
/// frame that was not decoded, and the decode work either cost: the frame's
/// bytes plus the bytes decoded from it, at most twice
/// [`DECODED_EVENT_BYTES`] and one byte. A read charges that work whatever the
/// outcome, so frames that fail late cannot repeat it without bound.
fn decode_event(frame: &[u8]) -> (Result<Vec<u8>, &'static str>, usize) {
    let (decoded, produced) = decode_zstd_metered(frame, DECODED_EVENT_BYTES);
    let decoded = decoded.map_err(|error| match error {
        ZstdError::OutputLimit | ZstdError::WindowLimit => OVERSIZED,
        ZstdError::Malformed | ZstdError::ChecksumMismatch => INVALID_COMPRESSED,
        ZstdError::DictionaryRequired => UNDECODABLE,
    });
    (decoded, frame.len().saturating_add(produced))
}

pub(crate) struct OpenClawSqliteRead {
    pub(crate) records: Vec<PiNativeRecord>,
    /// Entry bytes read (`event_json` text or decoded `event_zstd` frames),
    /// which scale the source's bounds.
    pub(crate) bytes: usize,
    /// At most the retained bytes of what `records` are projected to.
    pub(crate) retained_bound: usize,
    /// Rows that were not read, by coordinates.
    pub(crate) quarantined: Vec<QuarantinedUnit>,
    /// When asked for, each row's stored `seq`, by the store-wide sequence
    /// number its entry has here. `None` for every row of a session that does
    /// not hold distinct non-negative integers, as its transcript read
    /// requires, or whose id that read does not find by its bytes.
    pub(crate) stored_seqs: Option<Vec<Option<u64>>>,
    /// When asked for, the sessions reported as a hash that their transcript
    /// read does not reach within the bounds of its lookup.
    pub(crate) unfound_sessions: BTreeSet<String>,
    /// When each row was created, in milliseconds since 1970, by the store-wide
    /// sequence number its entry has here. `None` where the store does not say.
    pub(crate) created_at: Vec<Option<i64>>,
    /// The position of each row in its session, by the same number.
    pub(crate) session_positions: Vec<u64>,
}

struct Row {
    session_id: String,
    created_at: Option<i64>,
    seq: Option<u64>,
    event: Option<Value>,
    code: Option<&'static str>,
}

pub(crate) fn extract_openclaw_sqlite_records(
    source: &Source,
    with_seqs: bool,
    lock_deadline: Option<std::time::Instant>,
) -> Result<OpenClawSqliteRead, SourceReadError> {
    // Opened like the OpenCode scan reader: discovery has already resolved
    // the path without following links. SQLITE_OPEN_NOFOLLOW would also
    // refuse a symlink anywhere in the path (such as macOS /var).
    let mut connection = Store::open(&source.path)?;
    connection.busy_timeout(crate::acquisition::unreadable::lock_wait(lock_deadline))?;
    let snapshot = connection.transaction()?;
    let rows = read_rows(&snapshot, source, with_seqs)?;
    let (by_bytes, unfound_sessions) = commit_with(snapshot, |snapshot| {
        if !with_seqs || !compares_bytes(snapshot, "transcript_events").unwrap_or(false) {
            return (false, BTreeSet::new());
        }
        let sessions = rows.0.iter().map(|row| row.session_id.as_str());
        let sessions = sessions.collect::<BTreeSet<_>>();
        (true, unfound_by_hash(snapshot, sessions, SESSION_SCAN))
    })?;

    let mut read = OpenClawSqliteRead {
        records: Vec::new(),
        bytes: 0,
        retained_bound: 0,
        quarantined: Vec::new(),
        stored_seqs: with_seqs.then(|| Vec::with_capacity(rows.0.len())),
        unfound_sessions,
        created_at: rows.0.iter().map(|row| row.created_at).collect(),
        session_positions: Vec::with_capacity(rows.0.len()),
    };
    let mut retained = RetainedBound::default();
    let mut sequence = 0u64;
    let mut index = 0;
    // Two stored IDs can be reported as one session, which then holds the rows of both.
    let mut lengths = HashMap::<String, u64>::new();
    while index < rows.0.len() {
        let session_id = rows.0[index].session_id.clone();
        let end = rows.0[index..]
            .iter()
            .position(|row| row.session_id != session_id)
            .map_or(rows.0.len(), |offset| index + offset);
        let session = &rows.0[index..end];
        if let Some(stored_seqs) = &mut read.stored_seqs {
            // Rows come in `seq` order, so equal ones are neighbors.
            let ordered = by_bytes
                && is_reported_as_stored(&session_id)
                && session.iter().all(|row| row.seq.is_some())
                && session.windows(2).all(|pair| pair[0].seq != pair[1].seq);
            stored_seqs.extend(session.iter().map(|row| row.seq.filter(|_| ordered)));
        }
        let reported = stated_session(&Value::String(session_id.clone()));
        let reported = reported.map(|(id, _)| id).unwrap_or_default();
        let reported = CorrelationId::source_reported(&reported)
            .map_or_else(|_| reported.clone(), |id| id.value().to_owned());
        let length = lengths.entry(reported).or_default();
        let before = *length;
        *length += session.len() as u64;
        read.session_positions.extend(before..*length);
        // Of all rows, also across one that cannot be read.
        let events = session.iter().filter(|row| row.code.is_none());
        let ownership = pi_ownership(&session_id, events.filter_map(|row| row.event.as_ref()));
        let mut values = Vec::new();
        let mut first = sequence;
        for row in session {
            match (&row.event, row.code) {
                (Some(event), None) => {
                    retained.add(event, 0);
                    values.push(event.clone());
                }
                (_, Some(code)) => {
                    // A gap ends one run of entries: the entries around it keep
                    // their own store-wide sequence numbers.
                    read.records.extend(pi_native_records(
                        std::mem::take(&mut values),
                        &ownership,
                        first,
                    ));
                    read.quarantined.push(QuarantinedUnit {
                        session_id: stated_session(&Value::String(session_id.clone()))
                            .filter(|_| ownership.is_ok())
                            .map(|(id, _)| id),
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
            .extend(pi_native_records(values, &ownership, first));
        index = end;
    }
    for record in &mut read.records {
        let row = usize::try_from(record.source_sequence).ok();
        let position = row.and_then(|row| read.session_positions.get(row));
        record.session_position = position.copied().unwrap_or(record.source_sequence);
    }
    mark_repeated_ids(&mut read.records, &read.created_at);
    read.bytes = rows.1;
    read.retained_bound = retained.bytes();
    Ok(read)
}

/// Marks every entry whose ID one that was created before it has. A copy can be
/// in a session that comes first, and must not take the ID from its original, nor
/// must an entry that is left out because its session has two owners.
fn mark_repeated_ids(records: &mut [PiNativeRecord], created_at: &[Option<i64>]) {
    let created = |record: &PiNativeRecord| {
        let row = usize::try_from(record.source_sequence).ok();
        let created = row.and_then(|row| created_at.get(row).copied().flatten());
        (created.unwrap_or(i64::MAX), record.source_sequence)
    };
    let mut first = HashMap::new();
    for record in records.iter().filter(|record| record.attestation.is_ok()) {
        if let Some(id) = &record.native_id {
            let first = first.entry(id.clone()).or_insert_with(|| created(record));
            *first = created(record).min(*first);
        }
    }
    for record in records {
        let first = record.native_id.as_ref().and_then(|id| first.get(id));
        record.repeats_id = first.is_some_and(|first| *first != created(record));
    }
}

/// Whether the store also says when a row was created.
fn check_columns(snapshot: &Connection) -> Result<bool, SourceReadError> {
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
        Ok(columns.iter().any(|name| name == "created_at"))
    } else {
        Err(SourceReadError::UnsupportedSchema)
    }
}

/// Every row in `(session_id, seq)` order, its `seq` only `with_seqs`, and the
/// entry bytes read.
fn read_rows(
    snapshot: &Connection,
    source: &Source,
    with_seqs: bool,
) -> Result<(Vec<Row>, usize), SourceReadError> {
    let created_at = if check_columns(snapshot)? {
        "created_at"
    } else {
        "NULL"
    };

    let record_bytes = i64::try_from(PRODUCTION_RECORD_BYTES).unwrap_or(i64::MAX);
    let seq = if with_seqs { "seq" } else { "NULL" };
    let mut statement = snapshot.prepare(&format!(
        "SELECT session_id, \
                CASE WHEN length(CAST(event_json AS BLOB)) <= ?1 THEN event_json END, \
                event_json IS NOT NULL, \
                CASE WHEN length(CAST(event_zstd AS BLOB)) <= ?1 THEN CAST(event_zstd AS BLOB) END, \
                event_zstd IS NOT NULL, {seq}, {created_at} \
         FROM transcript_events ORDER BY session_id, seq"
    ))?;
    let mut query = statement.query([record_bytes])?;
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    // Decode work of every frame, read or quarantined, within the source bound.
    let mut decode_work = 0usize;
    let mut names_session = false;
    while let Some(row) = query.next()? {
        let session_id = match row.get_ref(0)? {
            ValueRef::Text(id) => std::str::from_utf8(id).ok(),
            _ => None,
        };
        let session_id = session_id.filter(|id| !id.trim().is_empty());
        let session_id = session_id.map(str::to_owned);
        let text = stored_json(row.get_ref(1)?);
        let has_json: bool = row.get(2)?;
        let frame: Option<Vec<u8>> = row.get(3)?;
        let has_zstd: bool = row.get(4)?;
        let seq = match row.get_ref(5)? {
            ValueRef::Integer(seq) => u64::try_from(seq).ok(),
            _ => None,
        };
        let created_at = match row.get_ref(6)? {
            ValueRef::Integer(created_at) => Some(created_at),
            _ => None,
        };
        let (event, code) = match (text, has_json, frame, has_zstd) {
            (Some(text), true, _, _) => {
                admit(&mut bytes, text.len())?;
                (Some(entry(&text)), None)
            }
            (None, true, _, _) | (_, false, None, true) => (None, Some(OVERSIZED)),
            (_, false, Some(frame), _) => {
                let (decoded, work) = decode_event(&frame);
                admit(&mut decode_work, work)?;
                match decoded {
                    Ok(decoded) => {
                        admit(&mut bytes, decoded.len())?;
                        (Some(entry(&decoded)), None)
                    }
                    Err(code) => (None, Some(code)),
                }
            }
            (_, false, None, false) => (Some(Value::Null), None),
        };
        let units = telltale_schema::observation::SourceScale::for_source_bytes(bytes)
            .apply(PRODUCTION_NATIVE_UNITS);
        if rows.len() >= units {
            return Err(limit_error());
        }
        names_session |= session_id.is_some();
        rows.push(Row {
            // The row is joined to no other, whatever is stored beside it.
            session_id: session_id
                .unwrap_or_else(|| own_session_marker(event.as_ref().unwrap_or(&Value::Null))),
            created_at,
            seq,
            event,
            code,
        });
    }
    if !rows.is_empty() && !names_session {
        return Err(SourceReadError::SchemaDrift {
            client: source.client,
            source_id: source.source_id.clone(),
            detail: "no transcript event row names its session",
        });
    }
    // Then the entries are of another form, not some of them damaged.
    let mut entries = rows.iter().filter_map(|row| row.event.as_ref()).peekable();
    if entries.peek().is_some() && entries.all(Value::is_null) {
        return Err(SourceReadError::SchemaDrift {
            client: source.client,
            source_id: source.source_id.clone(),
            detail: "no transcript event row holds a readable entry",
        });
    }
    Ok((rows, bytes))
}

/// What `event_json` holds. A value of another type, or text that is no text, is
/// read as it is: it costs its own row and not the store.
fn stored_json(value: ValueRef<'_>) -> Option<Vec<u8>> {
    match value {
        ValueRef::Null => None,
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => Some(bytes.to_vec()),
        ValueRef::Integer(_) | ValueRef::Real(_) => Some(Vec::new()),
    }
}

/// The entry a row holds, null for one that is no JSON, which is no entry.
fn entry(text: &[u8]) -> Value {
    serde_json::from_slice(text).unwrap_or_default()
}

/// Adds bytes to a whole-store read total within the source bound.
fn admit(bytes: &mut usize, entry: usize) -> Result<(), SourceReadError> {
    *bytes = bytes
        .checked_add(entry)
        .filter(|total| *total <= PRODUCTION_SOURCE_BYTES)
        .ok_or_else(limit_error)?;
    Ok(())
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
    /// Entry bytes the window loaded: `event_json` text and decoded frames.
    pub(crate) bytes: usize,
}

pub(crate) enum SessionTranscript {
    Rows(TranscriptWindow),
    /// A row of the session has no non-negative integer `seq`, or two share
    /// one.
    Unordered,
}

/// Up to `limit` rows of the session whose terminal id is `session`, from
/// `seq >= from_seq` in `seq` order, in one read snapshot. An entry
/// (`event_json` text, or an `event_zstd` frame once decoded) is read while
/// it fits `read_bytes`, and after the first row also `window_bytes`; a first
/// row over `read_bytes` is not read (no rows, and `more`). Rows quarantined
/// as in a scan read are kept in place, loading nothing. `source.path` must
/// be resolved: the store is opened read-only by name, refusing a link in any
/// component.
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
    let Some(stored) = stored_session_id(snapshot, session, SESSION_EXACT, SESSION_SCAN)? else {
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
    // An `event_json` over the read budget is left in SQLite: only its length
    // is read. An `event_zstd` frame is loaded under `DECODED_EVENT_BYTES`
    // and decoded; its decoded size is then compared with the budget.
    let load = i64::try_from(PRODUCTION_RECORD_BYTES.min(read_bytes)).unwrap_or(i64::MAX);
    let lookahead = i64::try_from(limit.saturating_add(1)).map_err(|_| limit_error())?;
    let frame_bytes = i64::try_from(DECODED_EVENT_BYTES).unwrap_or(i64::MAX);
    let mut statement = snapshot.prepare(
        "SELECT seq, length(CAST(event_json AS BLOB)), \
                CASE WHEN length(CAST(event_json AS BLOB)) <= ?3 THEN event_json END, \
                CASE WHEN length(CAST(event_zstd AS BLOB)) <= ?5 THEN CAST(event_zstd AS BLOB) END, \
                event_zstd IS NOT NULL \
         FROM transcript_events WHERE session_id = ?1 AND seq >= ?2 ORDER BY seq LIMIT ?4",
    )?;
    let mut query = statement.query(rusqlite::params![
        stored,
        from,
        load,
        lookahead,
        frame_bytes
    ])?;
    let mut previous = None;
    // Decode work of the window's frames, read or quarantined.
    let mut decode_work = 0usize;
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
        // Not reached: a negative `seq` makes the session `Unordered` above.
        let seq = u64::try_from(seq).map_err(|_| std::io::Error::from(ErrorKind::InvalidData))?;
        let length: Option<i64> = row.get(1)?;
        let text = stored_json(row.get_ref(2)?);
        let frame: Option<Vec<u8>> = row.get(3)?;
        let compressed: bool = row.get(4)?;
        let cap = if window.rows.is_empty() {
            read_bytes
        } else {
            read_bytes.min(window_bytes)
        };
        let loaded = match (
            length.map(|length| usize::try_from(length).unwrap_or(usize::MAX)),
            text,
            frame,
        ) {
            (Some(length), _, _) if length > PRODUCTION_RECORD_BYTES => Err(OVERSIZED),
            (Some(length), _, _) if window.bytes.saturating_add(length) > cap => {
                window.more = true;
                break;
            }
            (Some(_), Some(text), _) => Ok(text),
            // Not reached: a length within the budget is within `load`.
            (Some(_), None, _) => return Err(std::io::Error::from(ErrorKind::InvalidData).into()),
            (None, _, Some(frame)) => {
                let (decoded, work) = decode_event(&frame);
                decode_work = decode_work.saturating_add(work);
                match decoded {
                    Ok(entry) if window.bytes.saturating_add(entry.len()) > cap => {
                        window.more = true;
                        break;
                    }
                    decoded => decoded,
                }
            }
            (None, _, None) if compressed => Err(OVERSIZED),
            (None, _, None) => Ok(Vec::new()),
        };
        let entry = match loaded {
            Ok(text) => {
                window.bytes += text.len();
                let value = entry(&text);
                let injected = injected(&value);
                let ownership = pi_ownership(&stored, [&value]);
                let mut records = pi_native_records(vec![value], &ownership, seq);
                let mut record = records.pop().expect("one entry maps to one record");
                record.injected = injected;
                Ok(record)
            }
            Err(code) => Err(code),
        };
        window.rows.push(TranscriptRow { seq, entry });
        // Decode work over the budget ends the window after the row that
        // reached it, so each window does at most one frame's work past it.
        if decode_work > cap {
            window.more = true;
            break;
        }
    }
    Ok(SessionTranscript::Rows(window))
}

/// A user message OpenClaw marked as another session's or its own
/// (`InputProvenance`, src/sessions/input-provenance.ts at b8952d47).
fn injected(entry: &Value) -> Option<InjectedText> {
    let message = entry.get("message")?;
    let kind = message.get("provenance")?.get("kind")?.as_str()?;
    (message.get("role").and_then(Value::as_str) == Some("user")
        && matches!(kind, "inter_session" | "internal_system"))
    .then_some(InjectedText::Marked)
}

/// A synthetic agent store with the pinned `transcript_events` columns and
/// the given `(session_id, seq, event)` rows. A string event is stored as its
/// bytes in `event_zstd` instead of `event_json`: not a zstd frame.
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
        source_id: NativeSource::OPENCLAW_SQLITE.source_id().to_owned(),
        path,
    };
    (directory, source)
}

/// Adds a row whose `event_zstd` holds `frame` to a [`fixture`] store.
#[cfg(test)]
pub(crate) fn insert_frame(source: &Source, session_id: &str, seq: i64, frame: &[u8]) {
    Connection::open(&source.path)
        .expect("fixture store")
        .execute(
            "INSERT INTO transcript_events (session_id, seq, created_at, event_zstd) \
             VALUES (?1, ?2, 0, ?3)",
            rusqlite::params![session_id, seq, frame],
        )
        .expect("fixture frame row");
}

#[cfg(test)]
mod tests;
