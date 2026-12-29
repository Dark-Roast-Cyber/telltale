//! OpenCode SQLite store access: one read-only snapshot per acquisition, the
//! v2 schema check, and bounded row admission shared by the v2 reader.
//! Stores without the v2 `session_v2`/`session_message` tables are refused
//! as unsupported (OpenCode's older `message`/`part` store is not read).

use super::session_message::{
    OpenCodeSessionMessageExtraction, extract_session_messages, look_back, ordered_sessions,
    require_session_message_schema,
};
use crate::acquisition::opened::Store;
use crate::acquisition::{SourceRead, TranscriptOrderBudget};
use crate::source_read::{SourceReadError, limit_error};
use crate::sources::sqlite_session::commit_with;
use rusqlite::Connection;
use serde_json::Value;
use telltale_schema::observation::LOCAL_MAX_STRING_BYTES;
use telltale_schema::source::Source;

#[cfg(test)]
thread_local! {
    static AFTER_INCREMENTAL_PAGE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static OWNED_SQLITE_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) struct IncrementalPageCallbackGuard;

/// Runs a test callback registered for the next incremental page boundary.
#[cfg(test)]
pub(super) fn run_incremental_page_callback() {
    if let Some(callback) = AFTER_INCREMENTAL_PAGE.with(|slot| slot.borrow_mut().take()) {
        callback();
    }
}

#[cfg(test)]
impl Drop for IncrementalPageCallbackGuard {
    fn drop(&mut self) {
        AFTER_INCREMENTAL_PAGE.with(|callback| callback.borrow_mut().take());
    }
}

#[cfg(test)]
pub(super) fn on_next_incremental_page(
    callback: impl FnOnce() + 'static,
) -> IncrementalPageCallbackGuard {
    AFTER_INCREMENTAL_PAGE.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some(Box::new(callback));
    });
    IncrementalPageCallbackGuard
}

/// With `transcript_order`, the extraction also names the sessions whose
/// transcript order the snapshot proves within that budget.
pub(crate) fn extract_opencode_native_source(
    source: &Source,
    read: SourceRead,
    transcript_order: Option<&TranscriptOrderBudget>,
    lock_deadline: Option<std::time::Instant>,
) -> Result<OpenCodeSessionMessageExtraction, SourceReadError> {
    let mut conn = Store::open(&source.path)?;
    conn.busy_timeout(crate::acquisition::unreadable::lock_wait(lock_deadline))?;
    let snapshot = conn.transaction()?;
    // The schema check is the first read of the snapshot, so a concurrent
    // migration cannot split it from the rows it governs.
    let parts = require_session_message_schema(&snapshot)?;
    let mut admission = SqliteAdmission::default();
    let mut extraction = extract_session_messages(&snapshot, read, parts, &mut admission)?;
    if read.is_routine() && !extraction.truncated {
        extraction.look_back = look_back(&snapshot, &extraction, &admission);
    }
    (extraction.ordered_sessions, extraction.unfound_sessions) =
        commit_with(snapshot, |snapshot| {
            transcript_order.map_or_else(Default::default, |budget| {
                let records = extraction.records.iter().chain(&extraction.untimed);
                ordered_sessions(snapshot, records, budget)
            })
        })?;
    Ok(extraction)
}

pub(super) fn sqlite_table_exists(
    conn: &Connection,
    table_name: &str,
) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' and name = ?1)",
        [table_name],
        |row| row.get::<_, bool>(0),
    )
}

pub(super) fn part_read_error(detail: &'static str) -> SourceReadError {
    SourceReadError::SchemaDrift {
        client: telltale_schema::clients::ClientId::OpenCode,
        source_id: "opencode.sqlite".to_owned(),
        detail,
    }
}

pub(super) const SQLITE_CELL_BYTES: usize = 8_388_608;
pub(super) const SQLITE_ENVELOPE_BYTES: usize = 134_217_728;
pub(super) const SQLITE_ROWS: usize = 100_000;

pub(super) struct SqliteAdmission {
    cell_limit: usize,
    byte_limit: usize,
    row_limit: usize,
    bytes: usize,
    rows: usize,
    /// Part entries and stored bytes of reasoning that a finished reader took.
    entries: usize,
    reasoning: usize,
}

impl Default for SqliteAdmission {
    fn default() -> Self {
        Self {
            cell_limit: SQLITE_CELL_BYTES,
            byte_limit: SQLITE_ENVELOPE_BYTES,
            row_limit: SQLITE_ROWS,
            bytes: 0,
            rows: 0,
            entries: 0,
            reasoning: 0,
        }
    }
}

#[cfg(test)]
impl SqliteAdmission {
    pub(super) fn with_limits(byte_limit: usize, row_limit: usize) -> Self {
        Self {
            byte_limit,
            row_limit,
            ..Self::default()
        }
    }
}

impl SqliteAdmission {
    pub(super) fn note_parts(&mut self, entries: usize, reasoning: usize) {
        self.entries = self.entries.saturating_add(entries);
        self.reasoning = self.reasoning.saturating_add(reasoning);
    }

    pub(super) fn parts(&self) -> (usize, usize) {
        (self.entries, self.reasoning)
    }

    /// What is left, of at most `bytes`, for rows that the read can do without.
    pub(super) fn rest(&self, bytes: usize) -> Self {
        Self {
            cell_limit: self.cell_limit,
            byte_limit: self.byte_limit.saturating_sub(self.bytes).min(bytes),
            row_limit: self.row_limit.saturating_sub(self.rows),
            entries: self.entries,
            reasoning: self.reasoning,
            ..Self::default()
        }
    }

    fn check_names(&self, stmt: &rusqlite::Statement<'_>) -> Result<(), SourceReadError> {
        for index in 0..stmt.column_count() {
            if stmt.column_name(index)?.len() > self.cell_limit {
                return Err(limit_error());
            }
        }
        Ok(())
    }

    fn admit(&mut self, row: &rusqlite::Row<'_>) -> Result<(), SourceReadError> {
        let rows = self.rows.checked_add(1).ok_or_else(limit_error)?;
        if rows > self.row_limit {
            return Err(limit_error());
        }
        let mut bytes = self.bytes;
        for index in 0..row.as_ref().column_count() {
            let cell_bytes = match row.get_ref(index)? {
                rusqlite::types::ValueRef::Null => 0,
                rusqlite::types::ValueRef::Integer(_) | rusqlite::types::ValueRef::Real(_) => 8,
                rusqlite::types::ValueRef::Text(value) | rusqlite::types::ValueRef::Blob(value) => {
                    value.len()
                }
            };
            if cell_bytes > self.cell_limit {
                return Err(limit_error());
            }
            bytes = bytes
                .checked_add(row.as_ref().column_name(index)?.len())
                .and_then(|bytes| bytes.checked_add(cell_bytes))
                .ok_or_else(limit_error)?;
            if bytes > self.byte_limit {
                return Err(limit_error());
            }
        }
        self.rows = rows;
        self.bytes = bytes;
        Ok(())
    }
}

pub(super) fn stream_sqlite_rows<P: rusqlite::Params>(
    stmt: &mut rusqlite::Statement<'_>,
    params: P,
    admission: &mut SqliteAdmission,
    remaining: Option<i64>,
    mut consume: impl FnMut(Value) -> Result<(), SourceReadError>,
) -> Result<usize, SourceReadError> {
    admission.check_names(stmt)?;
    let mut rows = stmt.query(params)?;
    let mut delivered = 0;
    while let Some(row) = rows.next()? {
        if remaining.is_some_and(|remaining| delivered as i64 >= remaining) {
            return Err(limit_error());
        }
        admission.admit(row)?;
        #[cfg(test)]
        OWNED_SQLITE_ROWS.with(|count| count.set(count.get() + 1));
        let mut object = serde_json::Map::new();
        for index in 0..row.as_ref().column_count() {
            let value = row.get_ref(index)?;
            object.insert(
                row.as_ref().column_name(index)?.to_owned(),
                sqlite_value_to_json(value),
            );
        }
        consume(Value::Object(object))?;
        delivered += 1;
    }
    Ok(delivered)
}

fn sqlite_value_to_json(value: rusqlite::types::ValueRef<'_>) -> Value {
    match value {
        rusqlite::types::ValueRef::Null => Value::Null,
        rusqlite::types::ValueRef::Integer(value) => Value::from(value),
        rusqlite::types::ValueRef::Real(value) => Value::from(value),
        rusqlite::types::ValueRef::Text(value) => {
            Value::String(String::from_utf8_lossy(value).to_string())
        }
        rusqlite::types::ValueRef::Blob(value) => {
            Value::String(format!("<blob:{} bytes>", value.len()))
        }
    }
}

pub(super) fn source_time_field(value: Option<&Value>, object_key: &str) -> Option<String> {
    let value = value?;
    match value {
        // A time that accounting could not hold is no time. It is optional, so
        // leaving it out costs nothing else of the row.
        Value::String(value) => (value.len() <= LOCAL_MAX_STRING_BYTES
            && !value.chars().any(char::is_control))
        .then(|| value.clone()),
        Value::Number(_) => value.as_i64().and_then(unix_millis_timestamp),
        Value::Object(values) => values
            .get(object_key)
            .or_else(|| values.get("created"))
            .or_else(|| values.get("start"))
            .and_then(|value| source_time_field(Some(value), object_key)),
        _ => None,
    }
}

fn unix_millis_timestamp(value: i64) -> Option<String> {
    let nanos = i128::from(value).checked_mul(1_000_000)?;
    let timestamp = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
    timestamp
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[cfg(test)]
mod tests;
