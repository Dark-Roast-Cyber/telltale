//! Snapshot checks and bounded session-id lookup shared by SQLite adapters.
//! Each adapter supplies the queries for its own schema.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
use telltale_schema::event::terminal_session_id;
use telltale_schema::observation::CorrelationId;

use crate::acquisition::stated_session;
use crate::source_read::{SourceReadError, limit_error};

/// Ends a read whose rows are complete, and returns what `proof` finds in its
/// snapshot. An error in `proof` costs the finding and nothing else.
///
/// The rows are of one snapshot if their transaction is still open here: it
/// holds the snapshot until it ends, and no other begins. A commit that fails
/// after `proof` says nothing against them. It had nothing to write, so it
/// fails only where a query met an error for which SQLite ended the
/// transaction (memory, I/O), or a damaged page, after which SQLite refuses to
/// commit. A query for the rows that meets one fails the read, so this one was
/// in `proof`, and what that found may be of another snapshot. The exception
/// is a damaged page of the planner's statistics, which SQLite reads by itself:
/// they choose how a query runs, not what it returns.
pub(super) fn commit_with<T: Default>(
    snapshot: rusqlite::Transaction<'_>,
    proof: impl FnOnce(&Connection) -> T,
) -> rusqlite::Result<T> {
    if snapshot.is_autocommit() {
        // The transaction has ended, which this reports as an error.
        return snapshot.commit().map(|()| T::default());
    }
    let found = proof(&snapshot);
    Ok(match snapshot.commit() {
        Ok(()) => found,
        Err(_) => T::default(),
    })
}

/// Whether an observation reports the session id `stored` unchanged. The
/// reader looks for the id that is reported, so a session stored under an id
/// that normalizes to another one has no records it can find.
pub(super) fn is_reported_as_stored(stored: &str) -> bool {
    CorrelationId::source_reported(stored).is_ok_and(|reported| reported.value() == stored)
}

/// Whether every column of `table` compares by `BINARY`, the collation of a
/// column that declares none. No pragma reports a column's collation.
pub(super) fn compares_bytes(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' \
         and lower(name) = ?1 and sql not like '%collate%')",
        [table],
        |row| row.get(0),
    )
}

/// The form a stored session id has in reported events: one that is no
/// identifier is reported by its marker.
fn reported_session_id(stored: &str) -> String {
    match stated_session(&Value::String(stored.to_owned())) {
        Some((id, _)) => terminal_session_id(&id),
        None => terminal_session_id(stored),
    }
}

/// Sessions scanned to match a terminal session id that is not the stored
/// one (a stored id with credential material is shown hashed), and the bytes
/// of one scanned id and of all of them. Past any bound the read fails.
const TRANSCRIPT_SESSION_SCAN: i64 = 100_000;
const TRANSCRIPT_SESSION_ID_BYTES: i64 = 4_096;
const TRANSCRIPT_SESSION_SCAN_BYTES: i64 = 8 * 1024 * 1024;

/// The stored session id whose terminal form is `session`, in a store read
/// per session. `exact` selects a row when its `?1` is a stored id. `scan`
/// lists each stored id once without sorting, as `(id, its byte length)`
/// with a NULL id when the length exceeds `?1`, at most `?2` rows: SQL
/// leaves an oversized id out of the row, so the read fails before holding
/// it.
pub(super) fn stored_session_id(
    conn: &Connection,
    session: &str,
    exact: &str,
    scan: &str,
) -> Result<Option<String>, SourceReadError> {
    if terminal_session_id(session) == session
        && conn
            .query_row(exact, [session], |_| Ok(()))
            .optional()?
            .is_some()
    {
        return Ok(Some(session.to_owned()));
    }
    let mut found = None;
    walk_stored_session_ids(conn, scan, |stored| {
        if reported_session_id(stored) == session {
            found = Some(stored.to_owned());
        }
        found.is_some()
    })?;
    Ok(found)
}

/// Of `sessions`, the ids reported as a hash that [`stored_session_id`] does
/// not find with `scan` in this snapshot: before its walk passes a bound, it
/// lists no id with that hash, or another one first. One walk serves all.
pub(super) fn unfound_by_hash<'a>(
    conn: &Connection,
    sessions: impl IntoIterator<Item = &'a str>,
    scan: &str,
) -> BTreeSet<String> {
    let mut pending = sessions
        .into_iter()
        .map(|session| (reported_session_id(session), session))
        .filter(|(hash, session)| hash != session)
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut unfound = BTreeSet::new();
    if !pending.is_empty() {
        // A walk that fails has found what it listed before.
        let _ = walk_stored_session_ids(conn, scan, |stored| {
            if let Some(session) = pending.remove(&reported_session_id(stored))
                && session != stored
            {
                unfound.insert(session.to_owned());
            }
            pending.is_empty()
        });
    }
    unfound.extend(pending.into_values().map(str::to_owned));
    unfound
}

/// Gives `visit` each id `scan` lists until it returns true. Past any bound
/// the walk fails.
fn walk_stored_session_ids(
    conn: &Connection,
    scan: &str,
    mut visit: impl FnMut(&str) -> bool,
) -> Result<(), SourceReadError> {
    let mut stmt = conn.prepare(scan)?;
    let mut rows = stmt.query(rusqlite::params![
        TRANSCRIPT_SESSION_ID_BYTES,
        TRANSCRIPT_SESSION_SCAN + 1
    ])?;
    let (mut scanned, mut bytes) = (0i64, 0i64);
    while let Some(row) = rows.next()? {
        scanned += 1;
        bytes = bytes.saturating_add(row.get::<_, i64>(1)?);
        let stored: Option<String> = row.get(0)?;
        let Some(stored) = stored else {
            return Err(limit_error());
        };
        if scanned > TRANSCRIPT_SESSION_SCAN || bytes > TRANSCRIPT_SESSION_SCAN_BYTES {
            return Err(limit_error());
        }
        if visit(&stored) {
            break;
        }
    }
    Ok(())
}
