//! What waits in the outbox, what was given up, and what of it needs someone to act.

use rusqlite::{OptionalExtension, params};

use super::storage::{storage_error, storage_message};
use super::{
    DeliveryErrorClass, DeliveryState, Outbox, decode_error_class, stored_sink_identities,
    validate_sink_ids,
};

/// For how long events ask for attention that nobody may want or be able to send: those
/// that a receiver refused for good and those that rest. After that the count is left.
const LIMITED_ATTENTION_MILLIS: i64 = 7 * 24 * 60 * 60 * 1_000;
/// An event can wait for less than this without a reason to look.
const PENDING_ATTENTION_SECONDS: u64 = 60 * 60;

const BLOCKED: &str = "delivery_blocked";
const GIVEN_UP: &str = "delivery_given_up";
const PENDING: &str = "delivery_pending";
const RESTING: &str = "delivery_resting";
/// All that a sink can ask attention for. They are public values.
pub(crate) const ATTENTION_REASONS: [&str; 4] = [BLOCKED, GIVEN_UP, PENDING, RESTING];

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub(crate) struct DurableSinkHealth {
    pub(crate) sink_id: String,
    /// Pending includes retry-delayed and blocked deliveries. Acked, dead and resting
    /// ones are excluded.
    pub(crate) pending_depth: u64,
    pub(crate) pending_bytes: u64,
    pub(crate) oldest_pending_age_seconds: Option<u64>,
    /// Those of `pending_depth` that are not sent before someone acts.
    pub(crate) blocked_count: u64,
    /// All dead rows, also those closed because their event was not to be sent.
    pub(crate) dead_count: u64,
    pub(crate) given_up_count: u64,
    /// Those given up after a temporary failure, so that sending again can help.
    pub(crate) given_up_retryable_count: u64,
    /// Those that wait for a sink that is not configured.
    pub(crate) resting_count: u64,
    pub(crate) last_success_at: Option<i64>,
    pub(crate) last_error_at: Option<i64>,
    pub(crate) last_error_class: Option<DeliveryErrorClass>,
    pub(crate) last_error_status: Option<u16>,
    /// Closed codes, as `telltale status` lists them.
    pub(crate) attention_reasons: Vec<&'static str>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct DurableHealth {
    pub(crate) sinks: Vec<DurableSinkHealth>,
}

/// The deliveries of a sink that share a state and an error.
struct Group {
    state: DeliveryState,
    class: Option<DeliveryErrorClass>,
    count: u64,
    bytes: u64,
    /// In seconds, as events have it.
    oldest_created_at: i64,
    /// In milliseconds: when the last one failed for good, or came or was tried.
    newest: i64,
    /// Whether one was updated before its event came, or before the outbox was made.
    has_wrong_time: bool,
}

type SinkNames = (Vec<String>, Option<Vec<String>>);

impl Outbox {
    /// Return bounded metadata-only health for the configured sinks, or for all when
    /// none is given, and for those that are not configured while events rest for them.
    /// Payload bytes are used only through SQLite's length metadata and are never
    /// loaded or inspected.
    pub(crate) fn health(
        &self,
        sink_ids: &[&str],
        now_seconds: i64,
    ) -> Result<DurableHealth, Box<dyn std::error::Error>> {
        // A scan can change the sinks meanwhile. All are counted by the names of one moment,
        // and one statement counts the rows of each. One transaction for everything would
        // keep a scan from storing what it sent, for longer than it waits.
        let (known, configured) = self.sink_names()?;
        let asked = if sink_ids.is_empty() {
            known.clone()
        } else {
            validate_sink_ids(sink_ids, false)?
        };
        let mut sinks = Vec::with_capacity(asked.len());
        for sink_id in &asked {
            // A caller that names its sinks has them configured.
            let is_configured =
                !sink_ids.is_empty() || configured.as_ref().is_none_or(|ids| ids.contains(sink_id));
            sinks.push(self.sink_health(sink_id, is_configured, now_seconds)?);
        }
        for sink_id in known.iter().filter(|sink_id| !asked.contains(sink_id)) {
            let health = self.sink_health(sink_id, false, now_seconds)?;
            if health.resting_count > 0 {
                sinks.push(health);
            }
        }
        Ok(DurableHealth { sinks })
    }

    /// All sinks that ever had an event, and those of the last scan.
    fn sink_names(&self) -> Result<SinkNames, Box<dyn std::error::Error>> {
        let moment = self
            .connection
            .unchecked_transaction()
            .map_err(|error| storage_error("list durable health sinks", error))?;
        Ok((self.known_sinks()?, stored_sink_identities(&moment)?))
    }

    fn known_sinks(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let failed = |error| storage_error("list durable health sinks", error);
        let mut statement = self
            .connection
            .prepare("SELECT sink_id FROM sink_health ORDER BY sink_id")
            .map_err(failed)?;
        let rows = statement.query_map([], |row| row.get(0)).map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)
    }

    fn sink_health(
        &self,
        sink_id: &str,
        is_configured: bool,
        now_seconds: i64,
    ) -> Result<DurableSinkHealth, Box<dyn std::error::Error>> {
        let mut health = self.sink_history(sink_id)?;
        let mut oldest = None::<i64>;
        let mut oldest_pending = None::<i64>;
        let mut refused_lately = false;
        let mut rests_lately = false;
        let now_millis = now_seconds.saturating_mul(1_000);
        for group in self.delivery_groups(sink_id)? {
            let class = group.class;
            // A time that cannot be right ends nothing.
            let is_recent = group.has_wrong_time
                || group.newest.saturating_add(LIMITED_ATTENTION_MILLIS) > now_millis;
            match group.state {
                DeliveryState::Pending | DeliveryState::Blocked if !is_configured => {
                    health.resting_count += group.count;
                    rests_lately |= is_recent;
                }
                DeliveryState::Pending | DeliveryState::Blocked => {
                    let is_blocked = group.state == DeliveryState::Blocked;
                    health.pending_depth += group.count;
                    health.pending_bytes = health.pending_bytes.saturating_add(group.bytes);
                    let earlier = |known: Option<i64>| {
                        Some(known.map_or(group.oldest_created_at, |at| {
                            at.min(group.oldest_created_at)
                        }))
                    };
                    oldest = earlier(oldest);
                    if is_blocked {
                        health.blocked_count += group.count;
                    } else {
                        oldest_pending = earlier(oldest_pending);
                    }
                }
                DeliveryState::Dead => {
                    health.dead_count += group.count;
                    let Some(class) = class else { continue };
                    health.given_up_count += group.count;
                    if class.is_retryable() {
                        health.given_up_retryable_count += group.count;
                    } else {
                        refused_lately |= is_recent;
                    }
                }
                DeliveryState::Acked => {}
            }
        }
        let age = |at: i64| u64::try_from(now_seconds.saturating_sub(at)).unwrap_or(0);
        health.oldest_pending_age_seconds = oldest.map(age);
        let waits_long = oldest_pending.is_some_and(|at| age(at) >= PENDING_ATTENTION_SECONDS);
        health.attention_reasons = [
            (health.blocked_count > 0, BLOCKED),
            (
                is_configured && (health.given_up_retryable_count > 0 || refused_lately),
                GIVEN_UP,
            ),
            (waits_long, PENDING),
            (rests_lately, RESTING),
        ]
        .into_iter()
        .filter_map(|(applies, reason)| applies.then_some(reason))
        .collect();
        Ok(health)
    }

    fn delivery_groups(&self, sink_id: &str) -> Result<Vec<Group>, Box<dyn std::error::Error>> {
        let failed = |error| storage_error("query durable health", error);
        let mut statement = self
            .connection
            .prepare(
                "SELECT state, last_error_class, last_error_status, COUNT(*),
                        COALESCE(SUM(length(events.payload)), 0), MIN(events.created_at),
                        MAX(CASE state WHEN 'dead' THEN updated_at
                            ELSE MAX(updated_at, events.created_at * 1000) END),
                        MAX(MAX(updated_at / 1000, IIF(state = 'dead', 0, events.created_at))
                            < MAX(events.created_at, COALESCE(
                            (SELECT created_at FROM events ORDER BY rowid LIMIT 1), 0)))
                 FROM deliveries
                 JOIN events ON events.event_id = deliveries.event_id
                 WHERE sink_id = ?1 AND state IN ('pending', 'blocked', 'dead')
                 GROUP BY state, last_error_class, last_error_status",
            )
            .map_err(failed)?;
        let mut rows = statement.query(params![sink_id]).map_err(failed)?;
        let mut groups = Vec::new();
        while let Some(row) = rows.next().map_err(failed)? {
            let count = |at| {
                let value = row.get::<_, i64>(at).map_err(failed)?;
                u64::try_from(value).map_err(|_| storage_message("durable health count is invalid"))
            };
            let state: String = row.get(0).map_err(failed)?;
            let class: Option<String> = row.get(1).map_err(failed)?;
            groups.push(Group {
                state: DeliveryState::from_str(&state)
                    .ok_or_else(|| storage_message("stored delivery state is invalid"))?,
                class: decode_error_class(class.as_deref(), row.get(2).map_err(failed)?)?,
                count: count(3)?,
                bytes: count(4)?,
                oldest_created_at: row.get(5).map_err(failed)?,
                newest: row.get(6).map_err(failed)?,
                has_wrong_time: row.get(7).map_err(failed)?,
            });
        }
        Ok(groups)
    }

    /// The last success and the last error of a sink.
    fn sink_history(&self, sink_id: &str) -> Result<DurableSinkHealth, Box<dyn std::error::Error>> {
        let history = self
            .connection
            .query_row(
                "SELECT last_success_at, last_error_at, last_error_class, last_error_status
                 FROM sink_health WHERE sink_id = ?1",
                params![sink_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| storage_error("query sink health history", error))?;
        let (last_success_at, last_error_at, class, status) = history.unwrap_or_default();
        Ok(DurableSinkHealth {
            sink_id: sink_id.to_owned(),
            last_success_at,
            last_error_at,
            last_error_class: decode_error_class(class.as_deref(), status)?,
            last_error_status: status
                .map(u16::try_from)
                .transpose()
                .map_err(|_| storage_message("stored sink health error status is invalid"))?,
            ..DurableSinkHealth::default()
        })
    }
}
