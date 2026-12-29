//! What happens to waiting deliveries when the names of the durable sinks change.
//!
//! A sink is its name. Deliveries of a name that is not configured rest: nothing sends
//! them, and they take no room in the queue. That is no state of a row. It follows from
//! the names of the last scan, so earlier releases find nothing they do not know.
//!
//! Once the name is configured again they wait like any other. They were counted when they
//! came, and counted again they could fill the queue and stop every scan. So the outbox
//! keeps up to which row the deliveries of a sink do not count. The same goes for those
//! that an operator releases.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::storage::storage_error;
use super::{Outbox, stored_sink_identities, write_meta};
use crate::sink::terminal_health_sink_id;

/// The sinks that are sent to, and after which row their deliveries count. An outbox that
/// never saw a scan sends to all it knows.
pub(super) const COUNTED: &str = "WITH counted(id, after) AS (
    SELECT sink_id, COALESCE((SELECT CAST(value AS INTEGER) FROM meta
                              WHERE key = 'uncounted_up_to:' || sink_id), 0)
    FROM sink_health
    WHERE COALESCE((SELECT sink_id IN (SELECT value FROM json_each(meta.value))
                    FROM meta WHERE key = 'durable_sink_ids'), 1))";

fn failed(error: rusqlite::Error) -> Box<dyn std::error::Error> {
    storage_error("change the durable sinks", error)
}

/// The deliveries of a sink up to this row take no room in the queue any more.
pub(super) fn count_after(
    connection: &Connection,
    sink_id: &str,
    row: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = format!("uncounted_up_to:{sink_id}");
    let sql = "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1";
    let stored = connection.query_row(sql, params![key], |row| row.get::<_, i64>(0));
    let stored = stored.optional().map_err(failed)?.unwrap_or(0);
    if row > stored {
        write_meta(connection, &key, &row)?;
    }
    Ok(())
}

pub(super) fn is_configured(
    connection: &Connection,
    sink_id: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let stored = stored_sink_identities(connection)?;
    Ok(stored.is_none_or(|ids| ids.iter().any(|id| id == sink_id)))
}

impl Outbox {
    /// Whether the last scan had this sink. An outbox without a scan has any.
    pub(crate) fn sends_to(&self, sink_id: &str) -> Result<bool, Box<dyn std::error::Error>> {
        is_configured(&self.connection, sink_id)
    }

    /// From now on these are the sinks. All that is in the log was read for the earlier
    /// ones.
    pub(super) fn change_sinks(
        &mut self,
        before: &[String],
        sink_ids: &[String],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        for gone in before.iter().filter(|id| !sink_ids.contains(id)) {
            let (waiting, _) = waiting(&transaction, gone)?;
            let gone = terminal_health_sink_id(gone);
            crate::sink::warn(&format!(
                "sink {gone} is no longer configured: it does not get what scans find from now on. {waiting} waiting event(s) rest until a sink of that name is back"
            ));
        }
        for added in sink_ids.iter().filter(|id| !before.contains(id)) {
            let (waiting, last) = waiting(&transaction, added)?;
            count_after(&transaction, added, last)?;
            if waiting > 0 {
                let added = terminal_health_sink_id(added);
                crate::sink::warn(&format!(
                    "sink {added} is configured again: {waiting} event(s) that rested go on to it"
                ));
            }
        }
        write_meta(&transaction, "durable_sink_ids", &sink_ids)?;
        transaction.commit().map_err(failed)
    }
}

/// How many deliveries wait for a sink, and the row of the last one.
fn waiting(
    connection: &Connection,
    sink_id: &str,
) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    let sql = "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM deliveries
               WHERE sink_id = ?1 AND state IN ('pending', 'blocked')";
    let row = |row: &rusqlite::Row| Ok((row.get(0)?, row.get(1)?));
    connection
        .query_row(sql, params![sink_id], row)
        .map_err(failed)
}
