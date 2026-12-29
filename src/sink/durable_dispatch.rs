//! How long durable delivery may send, and what becomes of each row it sent.

use std::cell::Cell;
use std::time::Duration;

use super::outbox::{self, DeliveryState, DeliveryUpdate, Outbox, ReadyDelivery};
use super::{DeliveryErrorClass, SinkEntry, SinkFailure, after_write};
use crate::event::{PrivacySanitizer, SanitizationContext};

/// A receiver cannot put a retry off for longer than this.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// Why a row was not taken, and how long the receiver asked to wait.
pub(super) type Failure = ((DeliveryErrorClass, String), Option<Duration>);

/// For how long new deliveries may start. One scan has one for all it sends, so it
/// counts what each step of the scan spends.
#[derive(Debug)]
pub(crate) struct DeliveryBudget {
    limit: Duration,
    spent: Cell<Duration>,
    /// How many rows each sink may send at once, one after the other.
    pub(super) rows: usize,
}

impl DeliveryBudget {
    pub(super) fn new(limit: Duration, rows: usize) -> Self {
        Self {
            limit,
            spent: Cell::default(),
            rows,
        }
    }

    /// Of a scan that ends when it is done. What it does not send waits for the next.
    pub(crate) fn scan() -> Self {
        Self::new(Duration::from_secs(5), usize::MAX)
    }

    /// Of watch, which has another turn within a second and other things to do.
    pub(crate) fn turn() -> Self {
        Self::new(Duration::from_millis(100), 16)
    }

    /// Half of what is left.
    pub(super) fn half(&self) -> Self {
        Self::new(self.left() / 2, self.rows)
    }

    pub(super) fn left(&self) -> Duration {
        self.limit.saturating_sub(self.spent.get())
    }

    pub(super) fn spent(&self) -> Duration {
        self.spent.get()
    }

    pub(super) fn spend(&self, time: Duration) {
        self.spent.set(self.spent.get().saturating_add(time));
    }
}

/// One sink of a dispatch: the rows it may still send, and what failed.
pub(super) struct DeliveryLane<'a> {
    pub(super) entry: &'a SinkEntry,
    pub(super) rows: usize,
    pub(super) failures: Vec<SinkFailure>,
}

impl DeliveryLane<'_> {
    /// Older outboxes may contain delivery rows for operational failure alerts created
    /// before alert recursion was suppressed at ingest. Such a row is closed without a
    /// new failure signal; any other is given back to be sent.
    pub(super) fn close_failure_alert(
        &self,
        outbox: &mut Outbox,
        ready: ReadyDelivery,
        now: i64,
    ) -> Result<Option<ReadyDelivery>, Box<dyn std::error::Error>> {
        if !outbox::is_delivery_failure_alert_payload(&ready.payload) {
            return Ok(Some(ready));
        }
        let update = DeliveryUpdate {
            state: DeliveryState::Dead,
            attempts: next_attempt(&ready.row)?,
            next_attempt_at: None,
            last_error_class: None,
            updated_at: now,
        };
        outbox
            .record_delivery_at(&ready.row.event_id, self.entry.sink.name(), update)
            .map_err(after_write)?;
        Ok(None)
    }

    /// Records what became of a row. Says whether the next one can be sent: not after
    /// a failure that it would meet too, which would only use up its attempts.
    pub(super) fn record(
        &mut self,
        outbox: &mut Outbox,
        row: outbox::DeliveryRow,
        sent: Result<(), Failure>,
        now: i64,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let name = self.entry.sink.name();
        let attempts = next_attempt(&row)?;
        let mut update = DeliveryUpdate {
            state: DeliveryState::Acked,
            attempts,
            next_attempt_at: None,
            last_error_class: None,
            updated_at: now,
        };
        let Err(((class, message), asked)) = sent else {
            outbox
                .record_delivery_at(&row.event_id, name, update)
                .map_err(after_write)?;
            return Ok(true);
        };
        if class == DeliveryErrorClass::DurableStorage {
            // A storage-class result is not an event poison verdict. Leave the row
            // pending and fail the run rather than acknowledging or dead-lettering it.
            return Err(super::DeliveryError::new(class, attempts, message).into());
        }
        let class = match class {
            DeliveryErrorClass::HttpStatus { status } if status == 401 || status == 403 => {
                DeliveryErrorClass::AuthenticationBlocked { status }
            }
            class => class,
        };
        let retry = &self.entry.retry;
        update.last_error_class = Some(class);
        update.state = if matches!(
            class,
            DeliveryErrorClass::AuthenticationBlocked { .. }
                | DeliveryErrorClass::SinkResponseBlocked
        ) {
            DeliveryState::Blocked
        } else if class.is_retryable() && attempts < retry.max_attempts.max(1) {
            let at = outbox::next_retry_at(now, retry.base_delay_ms, attempts);
            let asked = asked.unwrap_or_default().min(MAX_RETRY_AFTER).as_millis();
            let asked = now.saturating_add(i64::try_from(asked).unwrap_or(i64::MAX));
            update.next_attempt_at = Some(at.max(asked));
            DeliveryState::Pending
        } else {
            DeliveryState::Dead
        };
        outbox
            .record_delivery_at(&row.event_id, name, update)
            .map_err(after_write)?;
        self.failures.push(SinkFailure {
            name: name.to_string(),
            kind: self.entry.transport.to_string(),
            class,
            attempts,
            error: format!(
                "durable delivery attempt for sink {}: {message}",
                PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, name),
            ),
            prior_attempts: row.attempts,
            prior_error_class: row.last_error_class,
            undelivered: None,
        });
        Ok(class.is_payload_rejection())
    }
}

fn next_attempt(row: &outbox::DeliveryRow) -> Result<u32, Box<dyn std::error::Error>> {
    row.attempts
        .checked_add(1)
        .ok_or_else(|| "durable delivery attempt count overflow".into())
}
