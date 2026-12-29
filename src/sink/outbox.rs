//! Durable delivery outbox: reconciles canonical JSONL into SQLite through a
//! durable cursor, then delivers at least once per sink with persistent retry
//! scheduling, bounded capacity and payload-independent health.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::jsonl::{JsonlGeneration, Tail, repair_tail};
use super::{DeliveryError, DeliveryErrorClass};
use crate::event::{
    Event, NATIVE_SCHEMA_VERSION, PrivacySanitizer, SanitizationContext,
    check_serialized_event_markers, serialize_event_for_emission,
};
use telltale_schema::event::EVENT3_MAX_INPUT_BYTES;
use telltale_sources::journal;

use crate::file_lock::{
    PinnedFile, SidecarLock, open_pinned_read, remove_verified_file, stable_file_identity,
    sync_parent,
};

mod health;
mod resting;
mod storage;
pub(crate) use health::ATTENTION_REASONS;
pub(crate) use storage::{
    acquire_admission_lock, refuse_if_database_held, reserved_outbox_paths,
    validate_outbox_jsonl_paths, validate_outbox_path_without_activation,
};
use storage::{storage_delivery_error, storage_error, storage_message};

const CURSOR_INTEGRITY_WINDOW: usize = 4 * 1024;
const MAX_CURSOR_TEXT: usize = 128;
// These say what a person can do, and have to fit the 200 bytes of a diagnostic.
const LAST_LOG_IS_GONE: &str = "the log last read is gone: something other than Telltale deleted, moved or replaced it. What durable delivery had not read of it is not sent. Delivery goes on with the logs there are";
const TRUNCATED_LOG: &str = "durable JSONL generation was truncated: the log last read is shorter than before. Set a new delivery.outbox_path: it resends all logs, not what waits only in the old outbox";
const CHANGED_LOG: &str = "durable JSONL generation integrity check failed: the log last read was changed. Set a new delivery.outbox_path: it resends all logs, not what waits only in the old outbox";
const CURSOR_IN_A_LINE: &str = "durable ingest cursor is not at a complete line boundary: the log last read was replaced. Set a new delivery.outbox_path: it resends all logs, not what waits only in the old outbox";
const OTHER_LOG_PATH: &str = "durable outbox is bound to a different canonical JSONL journal: the log path has changed. Set it back or set a new delivery.outbox_path";
const MAX_RETRY_DELAY_MILLIS: u64 = 24 * 60 * 60 * 1_000;
const MAX_CAPACITY_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const CAPACITY_READ_CHUNK_BYTES: usize = 64 * 1024;

pub(crate) const DEFAULT_MAX_PENDING_EVENTS: u64 = 100_000;
pub(crate) const DEFAULT_MAX_PENDING_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct CapacityLimits {
    pub(crate) max_pending_events: u64,
    pub(crate) max_pending_bytes: u64,
}

impl Default for CapacityLimits {
    fn default() -> Self {
        Self {
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            max_pending_bytes: DEFAULT_MAX_PENDING_BYTES,
        }
    }
}

/// Explicit SQLite settings used by every outbox connection.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct OutboxOpenProfile {
    pub(crate) busy_timeout: Duration,
    pub(crate) journal_mode: &'static str,
    pub(crate) synchronous: &'static str,
}

pub(crate) const OUTBOX_OPEN_PROFILE: OutboxOpenProfile = OutboxOpenProfile {
    busy_timeout: Duration::from_millis(5_000),
    journal_mode: "delete",
    synchronous: "full",
};

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct Event3DurablePayload {
    pub(crate) event_id: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) hash: [u8; 32],
    pub(crate) generation_id: Option<String>,
    pub(crate) generation_offset: Option<u64>,
}

/// The one terminal serialization produced for a prospective durable batch.
/// The payloads are used for capacity accounting; the newline-terminated bytes
/// are handed to the canonical JSONL sink so the event is not serialized again
/// between the capacity check and the durable first write.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct Event3DurableBatch {
    pub(crate) payloads: Vec<Event3DurablePayload>,
    pub(crate) jsonl_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct OutboxEvent {
    pub(crate) event_id: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) payload_hash: [u8; 32],
    pub(crate) created_at: i64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum DeliveryState {
    Pending,
    Acked,
    Blocked,
    Dead,
}

/// Durable lifecycle of a JSONL generation. The database keeps this metadata
/// after the corresponding file is removed so a historical generation cannot
/// be silently accepted again.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum GenerationLifecycle {
    Present,
    PrunePending,
    Pruned,
}

impl GenerationLifecycle {
    fn from_str(value: &str) -> Option<Self> {
        match value {
            "present" => Some(Self::Present),
            "prune_pending" => Some(Self::PrunePending),
            "pruned" => Some(Self::Pruned),
            _ => None,
        }
    }
}

impl DeliveryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Acked => "acked",
            Self::Blocked => "blocked",
            Self::Dead => "dead",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "acked" => Some(Self::Acked),
            "blocked" => Some(Self::Blocked),
            "dead" => Some(Self::Dead),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct DeliveryRow {
    pub(crate) event_id: String,
    pub(crate) sink_id: String,
    pub(crate) state: DeliveryState,
    pub(crate) attempts: u32,
    pub(crate) next_attempt_at: Option<i64>,
    pub(crate) last_error_class: Option<DeliveryErrorClass>,
    pub(crate) updated_at: i64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct DeliveryUpdate {
    pub(crate) state: DeliveryState,
    pub(crate) attempts: u32,
    pub(crate) next_attempt_at: Option<i64>,
    pub(crate) last_error_class: Option<DeliveryErrorClass>,
    pub(crate) updated_at: i64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct ReadyDelivery {
    pub(crate) row: DeliveryRow,
    pub(crate) payload: Vec<u8>,
}

/// Clock used by the durable scheduler. Retry times use Unix milliseconds so a
/// configured sub-second backoff cannot collapse into an immediate retry.
/// Dispatch work budgets use monotonic time, independently of retry eligibility.
pub(crate) trait DeliveryClock: Sync {
    fn now_millis(&self) -> i64;

    fn monotonic_now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

pub(crate) struct SystemDeliveryClock;

impl DeliveryClock for SystemDeliveryClock {
    fn now_millis(&self) -> i64 {
        unix_millis()
    }
}

/// Durable position in the canonical JSONL journal. The hashes cover bounded
/// bytes immediately before the position and at the beginning of the
/// generation; the file identity covers coordinated rename versus replacement.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct IngestCursor {
    pub(crate) journal_namespace: String,
    pub(crate) journal_path_hash: String,
    pub(crate) generation_id: String,
    pub(crate) byte_offset: u64,
    pub(crate) observed_length: u64,
    pub(crate) window_start: u64,
    pub(crate) prefix_hash: [u8; 32],
    pub(crate) window_hash: [u8; 32],
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub(crate) struct ReconcileResult {
    pub(crate) ingested_events: usize,
    pub(crate) ingested_bytes: usize,
    /// The names of the logs now read before which one is missing.
    pub(crate) missing_before: Vec<String>,
    /// The log last read is gone, and the user was told.
    pub(crate) told_of_gone_log: bool,
}

/// The file with a last line without a line end, and where that line starts.
type UnfinishedLine = (PathBuf, u64);

#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub(crate) struct PruneReport {
    pub(crate) pruned: usize,
    pub(crate) finalized_pending: usize,
    pub(crate) protected: usize,
    pub(crate) warnings: Vec<String>,
}

pub(crate) type MaintenanceResult = PruneReport;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
struct CapacityUsage {
    events: u64,
    bytes: u64,
}

#[derive(Debug, Default)]
struct CapacityInspection {
    base: CapacityUsage,
    payloads: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct Outbox {
    connection: Connection,
    #[cfg(test)]
    fail_next_prune_deletion: bool,
    #[cfg(test)]
    capacity_scan_limit: u64,
}

/// The pending row of a sink that came first and is due: not to be retried later (after
/// `?2`), or so much later (after `?3`) that a wrong clock planned it.
/// Each part takes its rows from the index, and rows without a wait lie there in the
/// order they came. Retries lie there by their time, so of those only the ones that are
/// due for the longest are compared.
const NEXT_READY_DELIVERY: &str = "SELECT event_id, sink_id, state, attempt_count,
        next_attempt_at, last_error_class, last_error_status, updated_at
     FROM deliveries
     WHERE rowid = (SELECT MIN(first) FROM (
         SELECT * FROM (
             SELECT rowid AS first FROM deliveries
             WHERE sink_id = ?1 AND state = 'pending' AND next_attempt_at IS NULL
             ORDER BY rowid LIMIT 1)
         UNION ALL SELECT * FROM (
             SELECT rowid FROM deliveries
             WHERE sink_id = ?1 AND state = 'pending' AND next_attempt_at <= ?2
             ORDER BY next_attempt_at LIMIT 64)
         UNION ALL SELECT * FROM (
             SELECT rowid FROM deliveries
             WHERE sink_id = ?1 AND state = 'pending' AND next_attempt_at > ?3
             ORDER BY next_attempt_at LIMIT 64)))";

/// Names an outbox and the deliveries it gave up: how many, when the newest, and
/// since when it holds events. `None` when there is no outbox or it never held any.
/// Rows closed because their event was not to be sent have no error and do not count.
pub(crate) fn given_up(path: &Path) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    name_given_up(&Outbox::open_read_only(path)?.connection)
}

fn name_given_up(connection: &Connection) -> Result<Option<String>, Box<dyn std::error::Error>> {
    // A release changes both counts, so they are read as of one moment.
    let connection = &connection
        .unchecked_transaction()
        .map_err(|error| storage_error("read given-up deliveries", error))?;
    let read = |sql: &str| {
        let row = |row: &rusqlite::Row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?));
        let found = connection.query_row(sql, [], row).optional();
        found.map_err(|error| storage_error("read given-up deliveries", error))
    };
    let Some((since, _)) = read("SELECT created_at, 0 FROM events ORDER BY rowid LIMIT 1")? else {
        return Ok(None);
    };
    let dead = read(
        "SELECT COUNT(*), COALESCE(MAX(updated_at), 0) FROM deliveries
         WHERE state = 'dead' AND last_error_class IS NOT NULL",
    )?;
    // Those that were released count on, so that only another one changes the name.
    let released = ReleasedGivenUp::read(connection)?;
    Ok(dead.map(|(count, newest)| {
        let count = count.saturating_add(released.count);
        format!("{count}@{}/{since}", newest.max(released.newest))
    }))
}

/// The given-up deliveries that were released so far, and when the newest of them was
/// given up.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct ReleasedGivenUp {
    count: i64,
    newest: i64,
}

impl ReleasedGivenUp {
    const KEY: &str = "released_given_up";

    fn read(connection: &Connection) -> Result<Self, Box<dyn std::error::Error>> {
        let sql = "SELECT value FROM meta WHERE key = ?1";
        let stored = connection.query_row(sql, params![Self::KEY], |row| row.get::<_, String>(0));
        let stored = stored
            .optional()
            .map_err(|error| storage_error("read released deliveries", error))?;
        stored.map_or(Ok(Self::default()), |stored| {
            serde_json::from_str(&stored)
                .map_err(|_| storage_message("stored count of released deliveries is invalid"))
        })
    }

    fn write(&self, connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
        write_meta(connection, Self::KEY, self)
    }
}

fn write_meta(
    connection: &Connection,
    key: &str,
    value: &impl serde::Serialize,
) -> Result<(), Box<dyn std::error::Error>> {
    let value = serde_json::to_string(value)
        .map_err(|error| storage_error("encode outbox metadata", error))?;
    connection
        .execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map(|_| ())
        .map_err(|error| storage_error("write outbox metadata", error))
}

/// What became of the given-up deliveries of a sink when they were released.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct GivenUpRelease {
    pub(crate) released: u64,
    /// Left as they are, because the sink refused them for good.
    pub(crate) refused: u64,
}

impl Outbox {
    pub(crate) fn check_capacity_for_payloads(
        &self,
        log_path: &Path,
        prospective: &[Event3DurablePayload],
        limits: CapacityLimits,
    ) -> Result<(), Box<dyn std::error::Error>> {
        validate_capacity_limits(limits)?;
        let _log_lock = SidecarLock::acquire_lock_only(log_path)
            .map_err(|error| storage_error("lock canonical JSONL for capacity", error))?;
        self.check_capacity_payloads_locked(log_path, prospective, limits)
    }

    fn capacity_scan_limit(&self) -> u64 {
        #[cfg(test)]
        {
            self.capacity_scan_limit
        }
        #[cfg(not(test))]
        {
            MAX_CAPACITY_SCAN_BYTES
        }
    }

    fn check_capacity_payloads_locked(
        &self,
        log_path: &Path,
        prospective: &[Event3DurablePayload],
        limits: CapacityLimits,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let inspection = self.inspect_capacity_inputs(log_path)?;
        let mut seen_payloads = inspection.payloads;
        let mut prospective_usage = CapacityUsage::default();

        for payload in prospective {
            validate_capacity_payload(payload)?;
            if event_is_already_stored(&self.connection, payload)? {
                continue;
            }
            if let Some(previous) = seen_payloads.get(&payload.event_id) {
                if previous != &payload.bytes {
                    return Err(payload_collision_error());
                }
                continue;
            }
            seen_payloads.insert(payload.event_id.clone(), payload.bytes.clone());
            prospective_usage.events = prospective_usage
                .events
                .checked_add(1)
                .ok_or_else(|| storage_message("durable capacity event count overflow"))?;
            prospective_usage.bytes = prospective_usage
                .bytes
                .checked_add(
                    u64::try_from(payload.bytes.len())
                        .map_err(|_| storage_message("durable capacity byte count is too large"))?,
                )
                .ok_or_else(|| storage_message("durable capacity byte count overflow"))?;
        }

        self.check_capacity_totals(inspection.base, prospective_usage, limits)
    }

    fn inspect_capacity_inputs(
        &self,
        log_path: &Path,
    ) -> Result<CapacityInspection, Box<dyn std::error::Error>> {
        let namespace = journal_namespace(&self.connection)?;
        let path_hash = journal_path_hash(log_path);
        let journal_bound = verify_journal_path_for_capacity(&self.connection, &path_hash)?;
        let generations = super::jsonl::discover_jsonl_generations(log_path)
            .map_err(|error| storage_error("discover JSONL generations for capacity", error))?;
        validate_generation_metadata_readonly(
            &self.connection,
            &path_hash,
            &generations,
            !journal_bound,
        )?;
        let cursor = read_ingest_cursor(&self.connection)?;
        let pending = query_pending_capacity(&self.connection)?;
        let unread = inspect_unread_jsonl_capacity(
            &self.connection,
            &generations,
            cursor.as_ref(),
            &namespace,
            &path_hash,
            self.capacity_scan_limit(),
        )?;
        let base = CapacityUsage {
            events: pending
                .events
                .checked_add(unread.base.events)
                .ok_or_else(|| storage_message("durable capacity event count overflow"))?,
            bytes: pending
                .bytes
                .checked_add(unread.base.bytes)
                .ok_or_else(|| storage_message("durable capacity byte count overflow"))?,
        };
        Ok(CapacityInspection {
            base,
            payloads: unread.payloads,
        })
    }

    fn check_capacity_totals(
        &self,
        base: CapacityUsage,
        projected: CapacityUsage,
        limits: CapacityLimits,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // A pre-existing queue may be over a newly lowered limit. It is still
        // safe to reconcile already accepted JSONL in that state; only a
        // prospective batch that adds unique queue usage is rejected.
        if projected.events == 0 && projected.bytes == 0 {
            return Ok(());
        }
        let total_events = base
            .events
            .checked_add(projected.events)
            .ok_or_else(|| storage_message("durable capacity event count overflow"))?;
        let total_bytes = base
            .bytes
            .checked_add(projected.bytes)
            .ok_or_else(|| storage_message("durable capacity byte count overflow"))?;
        if total_events > limits.max_pending_events {
            return Err(capacity_exceeded_error(
                "pending_events",
                base.events,
                total_events,
                limits.max_pending_events,
            ));
        }
        if total_bytes > limits.max_pending_bytes {
            return Err(capacity_exceeded_error(
                "pending_bytes",
                base.bytes,
                total_bytes,
                limits.max_pending_bytes,
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_event(
        &mut self,
        event: &Event,
        sink_ids: &[&str],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let payload = canonical_payload(event)?;
        let sink_ids = validate_sink_ids(sink_ids, true)?;

        let transaction = self
            .connection
            .transaction()
            .map_err(|error| storage_error("begin event insert", error))?;
        insert_payload_transaction(&transaction, &payload, &sink_ids)?;

        transaction
            .commit()
            .map_err(|error| storage_error("commit event insert", error))?;
        Ok(())
    }

    /// Reconcile complete canonical JSONL records from the persisted cursor.
    /// Event rows, per-sink rows, and cursor advancement share one SQLite
    /// transaction; a malformed record or storage failure therefore leaves the
    /// cursor at its previous committed position. An unfinished last line is put
    /// right once the cursor before it is committed, also in a rotated file, which
    /// would otherwise hide all later ones.
    pub(crate) fn reconcile_jsonl(
        &mut self,
        log_path: &Path,
        sink_ids: &[&str],
    ) -> Result<ReconcileResult, Box<dyn std::error::Error>> {
        let sink_ids = validate_sink_ids(sink_ids, false)?;
        let path_hash = journal_path_hash(log_path);
        let log_lock = SidecarLock::acquire_lock_only(log_path)
            .map_err(|error| storage_error("lock canonical JSONL", error))?;
        let mut result = ReconcileResult::default();
        let before = stored_sink_identities(&self.connection)?;
        if let Some(before) = before.filter(|before| *before != sink_ids) {
            // What is in the log and not read yet was written for the earlier sinks. If its
            // end is damaged, they stay the sinks until someone has repaired it. The next
            // batch is refused until then, whether the sinks change or not.
            if !self.read_log(log_path, &before, &path_hash, &log_lock, &mut result)? {
                return Ok(result);
            }
            self.change_sinks(&before, &sink_ids)?;
        }
        self.read_log(log_path, &sink_ids, &path_hash, &log_lock, &mut result)?;
        Ok(result)
    }

    /// Ingest all complete records for these sinks, over unfinished lines. Returns
    /// whether the whole log is read.
    fn read_log(
        &mut self,
        log_path: &Path,
        sink_ids: &[String],
        path_hash: &str,
        log_lock: &SidecarLock,
        result: &mut ReconcileResult,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let mut is_settled = false;
        loop {
            let (ingested, unfinished) =
                self.ingest_complete_records(log_path, sink_ids, path_hash, log_lock, is_settled)?;
            is_settled = true;
            result.ingested_events += ingested.ingested_events;
            result.ingested_bytes += ingested.ingested_bytes;
            result.missing_before.extend(ingested.missing_before);
            result.told_of_gone_log |= ingested.told_of_gone_log;
            let Some((path, confirmed)) = unfinished else {
                return Ok(true);
            };
            match repair_tail(&path, log_lock, confirmed)
                .map_err(|error| storage_error("repair the end of the JSONL", error))?
            {
                Tail::Repaired => {}
                // What is stored can still be delivered. The next batch is refused.
                Tail::Whole | Tail::Refused(_) => return Ok(false),
            }
        }
    }

    /// Ingest up to the first line without a line end. Returns the file it is in and
    /// where it starts, if there is one. The records of the files `is_settled` once and
    /// holds while the log is locked.
    fn ingest_complete_records(
        &mut self,
        log_path: &Path,
        sink_ids: &[String],
        path_hash: &str,
        log_lock: &SidecarLock,
        is_settled: bool,
    ) -> Result<(ReconcileResult, Option<UnfinishedLine>), Box<dyn std::error::Error>> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| storage_error("begin JSONL ingest", error))?;
        let mut current_cursor = read_ingest_cursor(&transaction)?;
        let generations = super::jsonl::discover_jsonl_generations(log_path)
            .map_err(|error| storage_error("discover JSONL generations", error))?;

        let namespace = journal_namespace(&transaction)?;
        ensure_journal_path(&transaction, path_hash)?;
        ensure_sink_identities(&transaction, sink_ids)?;
        // Without that file nothing shows what was read of the others. So all are read from
        // their start, as by a new outbox, but what is stored is known by its event ID.
        let is_gone = current_cursor.as_ref().is_some_and(|cursor| {
            let mut files = generations.iter();
            !files.any(|file| file.identity == cursor.generation_id)
        });
        if is_gone {
            forget_logs(&transaction)?;
            current_cursor = None;
        }
        let settled = if is_settled && !is_gone {
            validate_generation_metadata_readonly(&transaction, path_hash, &generations, false)?;
            Settled::default()
        } else {
            let settled = settle_generations(
                &transaction,
                path_hash,
                &generations,
                current_cursor.as_ref(),
            )?;
            ensure_generation_metadata(&transaction, path_hash, &generations)?;
            settled
        };

        if generations.is_empty() {
            if is_gone {
                super::warn(LAST_LOG_IS_GONE);
            }
            transaction
                .commit()
                .map_err(|error| storage_error("commit empty JSONL ingest", error))?;
            let ingested = ReconcileResult {
                told_of_gone_log: is_gone,
                ..ReconcileResult::default()
            };
            return Ok((ingested, None));
        }

        // Nothing before the cursor is read again, and nothing after an unfinished line
        // yet: that is put right first, and then this starts there.
        let first = current_cursor
            .as_ref()
            .and_then(|cursor| {
                generations
                    .iter()
                    .position(|file| file.identity == cursor.generation_id)
            })
            .unwrap_or(0);
        let mut snapshots = Vec::new();
        for generation in &generations[first..] {
            #[cfg(test)]
            GENERATIONS_READ.set(GENERATIONS_READ.get() + 1);
            let mut file = open_pinned_read(&generation.path)
                .map_err(|error| storage_error("open JSONL generation", error))?;
            let bytes = file
                .snapshot()
                .map_err(|error| storage_error("read JSONL generation", error))?;
            let is_unfinished = bytes.last().is_some_and(|byte| *byte != b'\n');
            snapshots.push(JournalSnapshot {
                name: file_name(&generation.path),
                identity: stable_file_identity(&generation.path)
                    .map_err(|error| storage_error("identify JSONL generation", error))?,
                bytes,
            });
            if is_unfinished {
                break;
            }
        }

        let plan =
            build_reconciliation_plan(&snapshots, current_cursor.as_ref(), &namespace, path_hash)?;
        // The cursor goes to the last of these files, so this is told once. A new outbox
        // cannot tell a missing log from one that an earlier outbox was done with.
        let missing_before = if current_cursor.is_some() {
            let read = &generations[first..first + snapshots.len()];
            names_after_a_gap(&transaction, log_path, read)?
        } else {
            Vec::new()
        };
        if plan.advance {
            for payload in &plan.payloads {
                insert_payload_transaction(&transaction, payload, sink_ids)?;
            }
            if let Some(cursor) = plan.cursor.as_ref() {
                write_ingest_cursor(&transaction, cursor)?;
            }
        }

        log_lock
            .verify_lock()
            .map_err(|error| storage_error("verify canonical JSONL lock", error))?;
        if is_gone {
            super::warn(LAST_LOG_IS_GONE);
        }
        for name in settled.unread {
            super::warn(&format!(
                "{name} was never read, so its events were not sent; an earlier release passed it over. To send them, use a new delivery.outbox_path"
            ));
        }
        if settled.deleted > 0 {
            let deleted = settled.deleted;
            super::warn(&format!(
                "{deleted} rotated local JSONL file(s) were deleted by something other than Telltale; their events are in the outbox, and delivery goes on"
            ));
        }
        for name in &missing_before {
            super::warn(&format!(
                "at least one local JSONL file is missing before {name}. Its events were not read, so durable delivery does not send them. Delivery goes on with the later files"
            ));
        }
        transaction
            .commit()
            .map_err(|error| storage_error("commit JSONL ingest", error))?;
        let ingested = ReconcileResult {
            ingested_events: plan.payloads.len(),
            ingested_bytes: plan.ingested_bytes,
            missing_before,
            told_of_gone_log: is_gone,
        };
        let unfinished = plan
            .unfinished
            .map(|(index, start)| (generations[first + index].path.clone(), start));
        Ok((ingested, unfinished))
    }

    /// Reconcile durable generation state with the files on disk and remove
    /// only rotated generations that are outside the configured keep window
    /// and have been completely ingested into durable SQLite state. The sidecar lock is acquired
    /// before the SQLite write transaction; the final transaction remains open
    /// across the verified unlink so a crash leaves a recoverable
    /// `prune_pending` row rather than claiming deletion early.
    pub(crate) fn prune_eligible_rotations(
        &mut self,
        log_path: &Path,
        keep: usize,
    ) -> MaintenanceResult {
        let mut report = PruneReport::default();
        let _log_lock = match SidecarLock::acquire_lock_only(log_path) {
            Ok(lock) => lock,
            Err(error) => {
                report.warning("acquire JSONL rotation lock", error);
                return report;
            }
        };
        let path_hash = journal_path_hash(log_path);
        let generations = match super::jsonl::discover_jsonl_generations(log_path) {
            Ok(generations) => generations,
            Err(error) => {
                report.warning("discover JSONL generations for pruning", error);
                return report;
            }
        };
        if !generations.iter().any(|generation| generation.is_active) {
            report.warning(
                "validate active JSONL generation for pruning",
                "active JSONL generation is missing",
            );
            return report;
        }
        if let Err(error) =
            validate_generation_metadata_readonly(&self.connection, &path_hash, &generations, false)
        {
            report.warning("validate JSONL generation metadata for pruning", error);
            return report;
        }
        let metadata = match read_generation_metadata(&self.connection) {
            Ok(metadata) => metadata,
            Err(error) => {
                report.warning("read JSONL generation metadata for pruning", error);
                return report;
            }
        };

        // Recovery is independent of the current keep window. In particular,
        // an absent pending file can be finalized even if later rotations have
        // moved the generation outside the originally selected candidate set.
        for record in metadata
            .iter()
            .filter(|record| record.lifecycle == GenerationLifecycle::PrunePending)
        {
            match self.recover_prune_pending(
                log_path,
                keep,
                record.generation_id.as_str(),
                &_log_lock,
            ) {
                Ok(PruneOutcome::Pruned) => {
                    report.pruned += 1;
                    report.finalized_pending += 1;
                }
                Ok(PruneOutcome::FinalizedAbsent) => {
                    report.finalized_pending += 1;
                }
                Ok(PruneOutcome::Protected) => {
                    report.protected += 1;
                    report.finalized_pending += 1;
                }
                Err(error) => report.warning("recover pending JSONL prune", error),
            }
        }

        // Walk the discovered order so the oldest eligible generation is
        // attempted first. Newest `keep` rotated files are never candidates;
        // older protected files remain in the database and on disk.
        for generation in generations.iter().filter(|generation| {
            !generation.is_active
                && !is_newest_kept_generation(&generations, &generation.identity, keep)
        }) {
            let Some(record) = metadata.iter().find(|record| {
                record.generation_id == generation.identity
                    && record.lifecycle == GenerationLifecycle::Present
            }) else {
                continue;
            };
            match generation_is_eligible(&self.connection, log_path, &generations, generation) {
                Ok(true) => {}
                Ok(false) => {
                    report.protected += 1;
                    continue;
                }
                Err(error) => {
                    report.warning("validate JSONL generation eligibility", error);
                    continue;
                }
            }
            match mark_generation_prune_pending(&mut self.connection, &record.generation_id) {
                Ok(true) => {}
                Ok(false) => {
                    report.warning(
                        "claim JSONL generation for pruning",
                        "generation lifecycle changed before pruning",
                    );
                    continue;
                }
                Err(error) => {
                    report.warning("mark JSONL generation prune pending", error);
                    continue;
                }
            }

            match self.recover_prune_pending(log_path, keep, &record.generation_id, &_log_lock) {
                Ok(PruneOutcome::Pruned) => report.pruned += 1,
                Ok(PruneOutcome::FinalizedAbsent) => report.finalized_pending += 1,
                Ok(PruneOutcome::Protected) => report.protected += 1,
                Err(error) => report.warning("complete JSONL generation prune", error),
            }
        }
        report
    }

    fn recover_prune_pending(
        &mut self,
        log_path: &Path,
        keep: usize,
        generation_id: &str,
        log_lock: &SidecarLock,
    ) -> Result<PruneOutcome, Box<dyn std::error::Error>> {
        let path_hash = journal_path_hash(log_path);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| storage_error("begin JSONL prune recovery", error))?;
        let generations = super::jsonl::discover_jsonl_generations(log_path)
            .map_err(|error| storage_error("rediscover JSONL generations for pruning", error))?;
        validate_generation_metadata_readonly(&transaction, &path_hash, &generations, false)?;

        let Some(generation) = generations
            .iter()
            .find(|generation| generation.identity == generation_id)
        else {
            log_lock.verify_lock().map_err(|error| {
                storage_error("verify JSONL lock before finalizing prune", error)
            })?;
            finalize_prune_pending_transaction(&transaction, generation_id)?;
            transaction
                .commit()
                .map_err(|error| storage_error("commit absent JSONL prune recovery", error))?;
            return Ok(PruneOutcome::FinalizedAbsent);
        };

        if generation.is_active || is_newest_kept_generation(&generations, generation_id, keep) {
            restore_present_transaction(&transaction, generation_id)?;
            log_lock.verify_lock().map_err(|error| {
                storage_error("verify JSONL lock while restoring generation", error)
            })?;
            transaction
                .commit()
                .map_err(|error| storage_error("commit restored JSONL generation", error))?;
            return Ok(PruneOutcome::Protected);
        }

        if !generation_is_eligible(&transaction, log_path, &generations, generation)? {
            restore_present_transaction(&transaction, generation_id)?;
            log_lock.verify_lock().map_err(|error| {
                storage_error("verify JSONL lock while protecting generation", error)
            })?;
            transaction
                .commit()
                .map_err(|error| storage_error("commit protected JSONL generation", error))?;
            return Ok(PruneOutcome::Protected);
        }

        log_lock.verify_lock().map_err(|error| {
            storage_error("verify JSONL lock before deleting generation", error)
        })?;
        #[cfg(test)]
        if self.fail_next_prune_deletion {
            self.fail_next_prune_deletion = false;
            return Err(storage_message(
                "synthetic JSONL generation deletion failure",
            ));
        }
        remove_verified_file(&generation.path, generation_id)
            .map_err(|error| storage_error("delete verified JSONL generation", error))?;
        sync_parent(log_path)
            .map_err(|error| storage_error("sync JSONL parent after pruning", error))?;
        log_lock
            .verify_lock()
            .map_err(|error| storage_error("verify JSONL lock after deleting generation", error))?;
        finalize_prune_pending_transaction(&transaction, generation_id)?;
        transaction
            .commit()
            .map_err(|error| storage_error("commit JSONL generation prune", error))?;
        Ok(PruneOutcome::Pruned)
    }

    pub(crate) fn get_event(
        &self,
        event_id: &str,
    ) -> Result<Option<OutboxEvent>, Box<dyn std::error::Error>> {
        let row = self
            .connection
            .query_row(
                "SELECT event_id, payload, payload_hash, created_at
                 FROM events WHERE event_id = ?1",
                params![event_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| storage_error("get event", error))?;
        let Some((stored_event_id, payload, stored_hash, created_at)) = row else {
            return Ok(None);
        };
        let payload_hash: [u8; 32] = stored_hash
            .as_slice()
            .try_into()
            .map_err(|_| storage_message("stored payload hash has an invalid length"))?;
        let actual_hash: [u8; 32] = Sha256::digest(&payload).into();
        if payload_hash != actual_hash {
            return Err(storage_message(
                "stored payload hash does not match its bytes",
            ));
        }
        validate_canonical_event_bytes(&payload, Some(&stored_event_id))
            .map_err(|error| storage_error("validate stored event", error))?;
        Ok(Some(OutboxEvent {
            event_id: stored_event_id,
            payload,
            payload_hash,
            created_at,
        }))
    }

    #[cfg(test)]
    pub(crate) fn get_delivery(
        &self,
        event_id: &str,
        sink_id: &str,
    ) -> Result<Option<DeliveryRow>, Box<dyn std::error::Error>> {
        let row = self
            .connection
            .query_row(
                "SELECT event_id, sink_id, state, attempt_count, next_attempt_at,
                        last_error_class, last_error_status, updated_at
                 FROM deliveries WHERE event_id = ?1 AND sink_id = ?2",
                params![event_id, sink_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| storage_error("get delivery state", error))?;
        let Some((
            event_id,
            sink_id,
            state,
            attempts,
            next_attempt_at,
            error_class,
            error_status,
            updated_at,
        )) = row
        else {
            return Ok(None);
        };
        let state = DeliveryState::from_str(&state)
            .ok_or_else(|| storage_message("stored delivery state is unknown"))?;
        let attempts = u32::try_from(attempts)
            .map_err(|_| storage_message("stored delivery attempt count is invalid"))?;
        let last_error_class = decode_error_class(error_class.as_deref(), error_status)?;
        Ok(Some(DeliveryRow {
            event_id,
            sink_id,
            state,
            attempts,
            next_attempt_at,
            last_error_class,
            updated_at,
        }))
    }

    pub(crate) fn next_ready_delivery(
        &self,
        sink_id: &str,
        now_millis: i64,
    ) -> Result<Option<ReadyDelivery>, Box<dyn std::error::Error>> {
        validate_sink_ids(&[sink_id], false)?;
        // No retry is planned further ahead than this. One that is comes from a clock
        // that was ahead, and is due now.
        let latest = now_millis.saturating_add(MAX_RETRY_DELAY_MILLIS as i64);
        let row = self
            .connection
            .query_row(
                NEXT_READY_DELIVERY,
                params![sink_id, now_millis, latest],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| storage_error("get ready delivery", error))?;
        let Some((
            event_id,
            stored_sink_id,
            state,
            attempts,
            next_attempt_at,
            error_class,
            error_status,
            updated_at,
        )) = row
        else {
            return Ok(None);
        };
        let state = DeliveryState::from_str(&state)
            .ok_or_else(|| storage_message("stored delivery state is unknown"))?;
        let attempts = u32::try_from(attempts)
            .map_err(|_| storage_message("stored delivery attempt count is invalid"))?;
        let last_error_class = decode_error_class(error_class.as_deref(), error_status)?;
        let row = DeliveryRow {
            event_id: event_id.clone(),
            sink_id: stored_sink_id,
            state,
            attempts,
            next_attempt_at,
            last_error_class,
            updated_at,
        };
        let event = self
            .get_event(&event_id)?
            .ok_or_else(|| storage_message("delivery state references a missing event"))?;
        Ok(Some(ReadyDelivery {
            row,
            payload: event.payload,
        }))
    }

    #[cfg(test)]
    pub(crate) fn ingest_cursor(&self) -> Result<Option<IngestCursor>, Box<dyn std::error::Error>> {
        read_ingest_cursor(&self.connection)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_prune_deletion(&mut self) {
        self.fail_next_prune_deletion = true;
    }

    #[cfg(test)]
    pub(crate) fn set_capacity_scan_limit(&mut self, limit: u64) {
        assert!(limit > 0, "capacity inspection limit must be nonzero");
        self.capacity_scan_limit = limit;
    }

    pub(crate) fn record_delivery_at(
        &mut self,
        event_id: &str,
        sink_id: &str,
        update: DeliveryUpdate,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if event_id.trim().is_empty() || sink_id.trim().is_empty() {
            return Err(canonical_error("outbox delivery identity is empty"));
        }
        if !matches!(update.state, DeliveryState::Pending) && update.next_attempt_at.is_some() {
            return Err(canonical_error(
                "terminal delivery state cannot have a next attempt time",
            ));
        }
        if update.next_attempt_at.is_some_and(|value| value < 0) {
            return Err(canonical_error("outbox next attempt time is invalid"));
        }
        let (error_class, error_status) = encode_error_class(update.last_error_class);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| storage_error("begin delivery state update", error))?;
        let changed = transaction
            .execute(
                "UPDATE deliveries
                 SET state = ?1, attempt_count = ?2, next_attempt_at = ?3,
                     last_error_class = ?4, last_error_status = ?5, updated_at = ?6
                 WHERE event_id = ?7 AND sink_id = ?8",
                params![
                    update.state.as_str(),
                    i64::from(update.attempts),
                    update.next_attempt_at,
                    error_class,
                    error_status,
                    update.updated_at,
                    event_id,
                    sink_id,
                ],
            )
            .map_err(|error| storage_error("record delivery state", error))?;
        if changed != 1 {
            return Err(storage_message("delivery state row does not exist"));
        }
        transaction
            .execute(
                "INSERT OR IGNORE INTO sink_health
                 (sink_id, last_success_at, last_error_at, last_error_class, last_error_status)
                 VALUES (?1, NULL, NULL, NULL, NULL)",
                params![sink_id],
            )
            .map_err(|error| storage_error("initialize sink health", error))?;
        if matches!(update.state, DeliveryState::Acked) {
            transaction
                .execute(
                    "UPDATE sink_health SET last_success_at = ?1 WHERE sink_id = ?2",
                    params![update.updated_at, sink_id],
                )
                .map_err(|error| storage_error("record sink success", error))?;
        }
        if update.last_error_class.is_some() {
            transaction
                .execute(
                    "UPDATE sink_health
                     SET last_error_at = ?1, last_error_class = ?2, last_error_status = ?3
                     WHERE sink_id = ?4",
                    params![update.updated_at, error_class, error_status, sink_id],
                )
                .map_err(|error| storage_error("record sink error", error))?;
        }
        transaction
            .commit()
            .map_err(|error| storage_error("commit delivery state update", error))?;
        Ok(())
    }

    /// Make every blocked delivery for a sink eligible for an immediate retry.
    /// Attempts and the last structured error remain history for operator
    /// inspection; only the state, retry time, and transition timestamp move. Those of a
    /// sink that is not configured rest, so none of them is released. Released ones do
    /// not count towards the limits any more, or they could keep the queue full.
    pub(crate) fn release_blocked_for_sink(
        &mut self,
        sink_id: &str,
        now: i64,
    ) -> Result<u64, DeliveryError> {
        let sink_id = validate_sink_ids(&[sink_id], false)
            .map_err(delivery_error_from_box)
            .and_then(|sink_ids| {
                sink_ids.into_iter().next().ok_or_else(|| {
                    DeliveryError::new(
                        DeliveryErrorClass::UnknownInternal,
                        0,
                        "validated sink identity is missing",
                    )
                })
            })?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| storage_delivery_error("begin blocked delivery release", error))?;
        if !resting::is_configured(&transaction, &sink_id).map_err(delivery_error_from_box)? {
            return Ok(0);
        }
        let last = "SELECT COALESCE(MAX(rowid), 0) FROM deliveries
                    WHERE sink_id = ?1 AND state = 'blocked'";
        let last = transaction
            .query_row(last, params![sink_id], |row| row.get(0))
            .map_err(|error| storage_delivery_error("find blocked deliveries", error))?;
        resting::count_after(&transaction, &sink_id, last).map_err(delivery_error_from_box)?;
        let changed = transaction
            .execute(
                "UPDATE deliveries
                 SET state = 'pending', next_attempt_at = ?1, updated_at = ?1
                 WHERE sink_id = ?2 AND state = 'blocked'",
                params![now, sink_id],
            )
            .map_err(|error| storage_delivery_error("release blocked deliveries", error))?;
        transaction
            .commit()
            .map_err(|error| storage_delivery_error("commit blocked delivery release", error))?;
        u64::try_from(changed).map_err(|_| {
            storage_delivery_error("count released blocked deliveries", "row count overflow")
        })
    }

    /// Make every delivery of a sink that was given up after a temporary failure
    /// eligible at once, with all its attempts. The last error stays for inspection.
    /// They do not count towards the limits, as they did not while they were given up. A
    /// sink that is not configured keeps them as they are.
    pub(crate) fn release_given_up_for_sink(
        &mut self,
        sink_id: &str,
        now: i64,
    ) -> Result<GivenUpRelease, Box<dyn std::error::Error>> {
        let sink_ids = validate_sink_ids(&[sink_id], true)?;
        let sink_id = &sink_ids[0];
        let failed = |error| storage_error("release given-up deliveries", error);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        if !resting::is_configured(&transaction, sink_id)? {
            return Ok(GivenUpRelease {
                released: 0,
                refused: 0,
            });
        }
        let mut last = 0;
        let mut statement = transaction
            .prepare(
                "SELECT last_error_class, last_error_status, COUNT(*), MAX(updated_at),
                        MAX(rowid)
                 FROM deliveries
                 WHERE sink_id = ?1 AND state = 'dead' AND last_error_class IS NOT NULL
                 GROUP BY last_error_class, last_error_status",
            )
            .map_err(failed)?;
        let row = |row: &rusqlite::Row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        };
        let groups = statement.query_map(params![sink_id], row).map_err(failed)?;
        let groups = groups.collect::<Result<Vec<_>, _>>().map_err(failed)?;
        drop(statement);
        let mut known = ReleasedGivenUp::read(&transaction)?;
        let mut result = GivenUpRelease {
            released: 0,
            refused: 0,
        };
        for (class, status, count, newest, last_row) in groups {
            let count_of = u64::try_from(count).unwrap_or(0);
            let is_temporary = decode_error_class(Some(&class), status)?
                .is_some_and(DeliveryErrorClass::is_retryable);
            if !is_temporary {
                result.refused += count_of;
                continue;
            }
            transaction
                .execute(
                    "UPDATE deliveries
                     SET state = 'pending', attempt_count = 0, next_attempt_at = ?1,
                         updated_at = ?1
                     WHERE sink_id = ?2 AND state = 'dead' AND last_error_class = ?3
                       AND last_error_status IS ?4",
                    params![now, sink_id, class, status],
                )
                .map_err(failed)?;
            result.released += count_of;
            last = last.max(last_row);
            known.count = known.count.saturating_add(count);
            known.newest = known.newest.max(newest);
        }
        if result.released > 0 {
            known.write(&transaction)?;
            resting::count_after(&transaction, sink_id, last)?;
        }
        transaction.commit().map_err(failed)?;
        Ok(result)
    }

    /// Operator action for a blocked sink/event. No automatic path calls this;
    /// a credential or endpoint repair must be explicit before the row is made
    /// eligible again.
    #[cfg(test)]
    pub(crate) fn release_blocked_delivery(
        &mut self,
        event_id: &str,
        sink_id: &str,
        now_millis: i64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let changed = self
            .connection
            .execute(
                "UPDATE deliveries
                 SET state = 'pending', attempt_count = 0, next_attempt_at = NULL,
                     last_error_class = NULL, last_error_status = NULL, updated_at = ?1
                 WHERE event_id = ?2 AND sink_id = ?3 AND state = 'blocked'",
                params![now_millis, event_id, sink_id],
            )
            .map_err(|error| storage_error("release blocked delivery", error))?;
        if changed != 1 {
            return Err(storage_message("blocked delivery state row does not exist"));
        }
        Ok(())
    }

    #[cfg(test)]
    fn meta_value(&self, key: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
        self.connection
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| storage_error("read metadata", error))
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum PruneOutcome {
    Pruned,
    FinalizedAbsent,
    Protected,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct GenerationMetadata {
    generation_id: String,
    journal_path_hash: String,
    observed_at: i64,
    lifecycle: GenerationLifecycle,
    pruned_at: Option<i64>,
}

impl PruneReport {
    fn warning(&mut self, context: &str, error: impl fmt::Display) {
        let rendered = format!(
            "{context}: {}",
            PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &error.to_string())
        );
        self.warnings
            .push(rendered.chars().take(200).collect::<String>());
    }
}

fn read_generation_metadata(
    connection: &Connection,
) -> Result<Vec<GenerationMetadata>, Box<dyn std::error::Error>> {
    let mut statement = connection
        .prepare(
            "SELECT generation_id, journal_path_hash, observed_at, lifecycle, pruned_at
             FROM journal_generations",
        )
        .map_err(|error| storage_error("read generation metadata", error))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })
        .map_err(|error| storage_error("read generation metadata", error))?;
    let mut metadata = Vec::new();
    for row in rows {
        let (generation_id, journal_path_hash, observed_at, lifecycle, pruned_at) =
            row.map_err(|error| storage_error("read generation metadata", error))?;
        let generation_id = bounded_cursor_text(&generation_id, "generation identity")?;
        let journal_path_hash = validate_journal_path_hash(&journal_path_hash)?;
        if observed_at < 0 {
            return Err(storage_message(
                "generation observation timestamp is invalid",
            ));
        }
        let lifecycle = GenerationLifecycle::from_str(&lifecycle)
            .ok_or_else(|| storage_message("stored generation lifecycle is unknown"))?;
        match lifecycle {
            GenerationLifecycle::Pruned if pruned_at.is_none() => {
                return Err(storage_message(
                    "pruned generation metadata has no prune timestamp",
                ));
            }
            GenerationLifecycle::Present | GenerationLifecycle::PrunePending
                if pruned_at.is_some() =>
            {
                return Err(storage_message(
                    "unpruned generation metadata has a prune timestamp",
                ));
            }
            _ => {}
        }
        if pruned_at.is_some_and(|value| value < 0) {
            return Err(storage_message("generation prune timestamp is invalid"));
        }
        metadata.push(GenerationMetadata {
            generation_id,
            journal_path_hash,
            observed_at,
            lifecycle,
            pruned_at,
        });
    }
    Ok(metadata)
}

fn mark_generation_prune_pending(
    connection: &mut Connection,
    generation_id: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| storage_error("begin generation prune claim", error))?;
    let changed = transaction.execute(
        "UPDATE journal_generations
             SET lifecycle = 'prune_pending', pruned_at = NULL
             WHERE generation_id = ?1 AND lifecycle = 'present'",
        params![generation_id],
    )?;
    transaction
        .commit()
        .map_err(|error| storage_error("commit generation prune claim", error))?;
    Ok(changed == 1)
}

fn restore_present_transaction(
    transaction: &Transaction<'_>,
    generation_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let changed = transaction.execute(
        "UPDATE journal_generations
         SET lifecycle = 'present', pruned_at = NULL
         WHERE generation_id = ?1 AND lifecycle = 'prune_pending'",
        params![generation_id],
    )?;
    if changed != 1 {
        return Err(storage_message(
            "generation is not pending prune during recovery",
        ));
    }
    Ok(())
}

fn finalize_prune_pending_transaction(
    transaction: &Transaction<'_>,
    generation_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let changed = transaction.execute(
        "UPDATE journal_generations
         SET lifecycle = 'pruned', pruned_at = ?1
         WHERE generation_id = ?2 AND lifecycle = 'prune_pending'",
        params![unix_seconds(), generation_id],
    )?;
    if changed != 1 {
        return Err(storage_message(
            "generation is not pending prune during finalization",
        ));
    }
    Ok(())
}

fn is_newest_kept_generation(
    generations: &[JsonlGeneration],
    generation_id: &str,
    keep: usize,
) -> bool {
    generations
        .iter()
        .filter(|generation| !generation.is_active)
        .rev()
        .take(keep)
        .any(|generation| generation.identity == generation_id)
}

fn generation_is_eligible(
    connection: &Connection,
    log_path: &Path,
    generations: &[JsonlGeneration],
    candidate: &JsonlGeneration,
) -> Result<bool, Box<dyn std::error::Error>> {
    if candidate.is_active {
        return Ok(false);
    }
    let path_hash = journal_path_hash(log_path);
    let cursor = read_ingest_cursor(connection)?;
    let Some(cursor) = cursor else {
        return Ok(false);
    };
    if cursor.journal_path_hash != path_hash {
        return Err(storage_message(
            "durable ingest cursor belongs to a different JSONL journal",
        ));
    }
    let candidate_index = generations
        .iter()
        .position(|generation| generation.identity == candidate.identity)
        .ok_or_else(|| storage_message("JSONL prune candidate is not currently observed"))?;
    let cursor_index = generations
        .iter()
        .position(|generation| generation.identity == cursor.generation_id)
        .ok_or_else(|| storage_message("durable ingest cursor generation is missing"))?;

    let mut candidate_file = open_pinned_read(&candidate.path)
        .map_err(|error| storage_error("open JSONL prune candidate", error))?;
    let candidate_identity = stable_file_identity(&candidate.path)
        .map_err(|error| storage_error("identify JSONL prune candidate", error))?;
    if candidate_identity != candidate.identity {
        return Err(storage_message(
            "JSONL prune candidate identity changed during inspection",
        ));
    }
    let candidate_bytes = candidate_file
        .snapshot()
        .map_err(|error| storage_error("read JSONL prune candidate", error))?;
    let candidate_identity_after = stable_file_identity(&candidate.path)
        .map_err(|error| storage_error("reidentify JSONL prune candidate", error))?;
    if candidate_identity_after != candidate.identity {
        return Err(storage_message(
            "JSONL prune candidate changed during inspection",
        ));
    }
    let snapshot = JournalSnapshot {
        name: file_name(&candidate.path),
        identity: candidate.identity.clone(),
        bytes: candidate_bytes,
    };
    let progress = parse_generation(&snapshot, 0)?;
    if !progress.complete {
        return Ok(false);
    }

    if cursor_index != candidate_index {
        let cursor_generation = &generations[cursor_index];
        let mut cursor_file = open_pinned_read(&cursor_generation.path)
            .map_err(|error| storage_error("open JSONL cursor generation", error))?;
        let cursor_identity = stable_file_identity(&cursor_generation.path)
            .map_err(|error| storage_error("identify JSONL cursor generation", error))?;
        if cursor_identity != cursor_generation.identity {
            return Err(storage_message(
                "JSONL cursor generation identity changed during inspection",
            ));
        }
        let bytes = cursor_file
            .snapshot()
            .map_err(|error| storage_error("read JSONL cursor generation", error))?;
        if stable_file_identity(&cursor_generation.path)
            .map_err(|error| storage_error("reidentify JSONL cursor generation", error))?
            != cursor_generation.identity
        {
            return Err(storage_message(
                "JSONL cursor generation changed during inspection",
            ));
        }
        // Keep the owned snapshot alive while cursor integrity is checked.
        return generation_is_eligible_with_cursor_snapshot(
            connection,
            &cursor,
            generations,
            candidate,
            GenerationEligibilitySnapshots {
                candidate_index,
                cursor_index,
                cursor_snapshot: &JournalSnapshot {
                    name: file_name(&cursor_generation.path),
                    identity: cursor_generation.identity.clone(),
                    bytes,
                },
                progress,
            },
        );
    }
    generation_is_eligible_with_cursor_snapshot(
        connection,
        &cursor,
        generations,
        candidate,
        GenerationEligibilitySnapshots {
            candidate_index,
            cursor_index,
            cursor_snapshot: &snapshot,
            progress,
        },
    )
}

struct GenerationEligibilitySnapshots<'a> {
    candidate_index: usize,
    cursor_index: usize,
    cursor_snapshot: &'a JournalSnapshot,
    progress: GenerationProgress,
}

fn generation_is_eligible_with_cursor_snapshot(
    connection: &Connection,
    cursor: &IngestCursor,
    generations: &[JsonlGeneration],
    candidate: &JsonlGeneration,
    snapshots: GenerationEligibilitySnapshots<'_>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let GenerationEligibilitySnapshots {
        candidate_index,
        cursor_index,
        cursor_snapshot,
        progress,
    } = snapshots;
    let candidate_generation = generations
        .get(candidate_index)
        .ok_or_else(|| storage_message("JSONL prune candidate index is invalid"))?;
    if candidate_generation.identity != candidate.identity {
        return Err(storage_message(
            "JSONL prune candidate changed during eligibility validation",
        ));
    }
    let cursor_generation = generations
        .get(cursor_index)
        .ok_or_else(|| storage_message("JSONL cursor generation index is invalid"))?;
    if cursor_generation.identity != cursor_snapshot.identity {
        return Err(storage_message(
            "JSONL cursor generation changed during eligibility validation",
        ));
    }
    verify_cursor_against_snapshot(cursor, cursor_snapshot)?;
    if candidate_index == cursor_index {
        return Ok(false);
    }
    let cursor_read = candidate_index < cursor_index;
    if !cursor_read {
        return Ok(false);
    }

    // Every record of the file must be stored with the same bytes. This also
    // protects against an in-place mutation that preserves the filesystem
    // identity: an identity alone proves coordinated rename, not unchanged
    // contents. The recorded places prove less: after an interrupted prune, those
    // of the deleted file are among them. Downstream acknowledgement is deliberately not part of
    // source-file pruning: pending, retrying, or blocked rows remain
    // replayable in SQLite.
    all_are_stored(connection, &progress.payloads)
}

/// Whether the outbox holds each of these records, from whatever file.
fn all_are_stored(
    connection: &Connection,
    payloads: &[Event3DurablePayload],
) -> Result<bool, Box<dyn std::error::Error>> {
    for payload in payloads {
        if !event_is_already_stored(connection, payload)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Debug)]
struct JournalSnapshot {
    name: String,
    identity: String,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct ReconciliationPlan {
    payloads: Vec<Event3DurablePayload>,
    cursor: Option<IngestCursor>,
    advance: bool,
    ingested_bytes: usize,
    /// The generation whose last line has no line end, and where that line starts.
    unfinished: Option<(usize, u64)>,
}

#[derive(Debug)]
struct GenerationProgress {
    next_offset: usize,
    complete: bool,
    payloads: Vec<Event3DurablePayload>,
}

fn validate_sink_ids(
    sink_ids: &[&str],
    require_one: bool,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut values = std::collections::BTreeSet::new();
    for sink_id in sink_ids {
        let sink_id = sink_id.trim();
        if sink_id.is_empty() {
            return Err(canonical_error("outbox sink identity is empty"));
        }
        if sink_id.len() > MAX_CURSOR_TEXT {
            return Err(canonical_error("outbox sink identity is too long"));
        }
        if sink_id.chars().any(char::is_control) {
            return Err(canonical_error(
                "outbox sink identity contains control characters",
            ));
        }
        values.insert(sink_id.to_string());
    }
    if require_one && values.is_empty() {
        return Err(canonical_error(
            "durable ingest requires a configured sink identity",
        ));
    }
    Ok(values.into_iter().collect())
}

fn verify_journal_path_for_capacity(
    connection: &Connection,
    path_hash: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let path_hash = validate_journal_path_hash(path_hash)?;
    let persisted = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'journal_path_hash'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| storage_error("read journal path identity", error))?;
    let Some(persisted) = persisted else {
        let has_state = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM events)
                   OR EXISTS(SELECT 1 FROM ingest_cursor)
                   OR EXISTS(SELECT 1 FROM journal_generations)",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|error| storage_error("inspect unbound journal state", error))?;
        return match has_state {
            0 => Ok(false),
            1 => Err(storage_message(
                "durable canonical JSONL journal identity is missing",
            )),
            _ => Err(storage_message(
                "durable canonical JSONL journal identity state is invalid",
            )),
        };
    };
    let persisted = validate_journal_path_hash(&persisted)?;
    if persisted != path_hash {
        return Err(storage_message(OTHER_LOG_PATH));
    }
    Ok(true)
}

fn validate_journal_path_hash(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    let value = bounded_cursor_text(value, "journal path hash")?;
    if value.len() != 64
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(storage_message("durable journal path identity is invalid"));
    }
    Ok(value)
}

fn validate_observed_generations(
    generations: &[JsonlGeneration],
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut identities = BTreeSet::new();
    for generation in generations {
        let identity = bounded_cursor_text(&generation.identity, "generation identity")?;
        if !identities.insert(identity.clone()) {
            return Err(storage_message(
                "durable JSONL generation identity is ambiguous",
            ));
        }
        let actual_identity = stable_file_identity(&generation.path)
            .map_err(|error| storage_error("identify JSONL generation", error))?;
        if actual_identity != identity {
            return Err(storage_message(
                "durable JSONL generation identity changed during inspection",
            ));
        }
    }
    Ok(identities)
}

/// Return the journal's recorded identities after checking them against disk.
/// Only ingest may record newly discovered generations.
fn validate_generation_metadata(
    connection: &Connection,
    path_hash: &str,
    generations: &[JsonlGeneration],
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let path_hash = validate_journal_path_hash(path_hash)?;
    let observed = validate_observed_generations(generations)?;
    let metadata = read_generation_metadata(connection)?;
    let mut persisted = BTreeSet::new();
    for record in metadata {
        if record.journal_path_hash != path_hash {
            return Err(storage_message(
                "durable generation metadata belongs to a different JSONL journal",
            ));
        }
        let generation_id = record.generation_id;
        let present = observed.contains(&generation_id);
        if !persisted.insert(generation_id.clone()) {
            return Err(storage_message(
                "durable JSONL generation metadata is invalid or ambiguous",
            ));
        }
        match record.lifecycle {
            GenerationLifecycle::Present if !present => {
                return Err(storage_message(
                    "durable JSONL generation metadata contains a missing present generation: a log file is gone or replaced. Move it back (not a copy) or set a new delivery.outbox_path",
                ));
            }
            GenerationLifecycle::Pruned if present => {
                let name = generations
                    .iter()
                    .find(|generation| generation.identity == generation_id)
                    .and_then(|generation| generation.path.file_name())
                    .unwrap_or_default()
                    .to_string_lossy();
                return Err(storage_message(format!(
                    "pruned durable JSONL generation reappeared as {name}, which has the identity of a deleted log. Set a new delivery.outbox_path, or move the file away if its events are not needed"
                )));
            }
            GenerationLifecycle::Present
            | GenerationLifecycle::PrunePending
            | GenerationLifecycle::Pruned => {}
        }
    }
    Ok(persisted)
}

/// Read-only form for capacity inspection and pruning: an unrecorded
/// generation is an error, except before the journal has been initialized
/// when `allow_uninitialized` is set.
fn validate_generation_metadata_readonly(
    connection: &Connection,
    path_hash: &str,
    generations: &[JsonlGeneration],
    allow_uninitialized: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let persisted = validate_generation_metadata(connection, path_hash, generations)?;
    if (allow_uninitialized && persisted.is_empty())
        || generations.iter().all(|g| persisted.contains(&g.identity))
    {
        return Ok(());
    }
    Err(storage_message(
        "durable JSONL generation metadata is missing an observed generation",
    ))
}

/// Starts the key of the note that a file was told as unread. The identity of the file
/// follows, and its length is the value.
const UNREAD_LOG: &str = "unread_log:";

/// What there is to tell once [`settle_generations`] is stored.
#[derive(Default)]
struct Settled {
    /// How many rotated files were deleted by someone else.
    deleted: usize,
    /// Files that an earlier release recorded but never read.
    unread: Vec<String>,
}

/// Bring the records of the log files up to date with what ordinary use does to them,
/// where it is certain that no event is passed over. All other differences are refused,
/// here or when the records are compared with the files.
fn settle_generations(
    transaction: &Transaction<'_>,
    path_hash: &str,
    generations: &[JsonlGeneration],
    cursor: Option<&IngestCursor>,
) -> Result<Settled, Box<dyn std::error::Error>> {
    #[cfg(test)]
    LOGS_SETTLED.set(LOGS_SETTLED.get() + 1);
    // Everything after the cursor will be read from its start, and nothing before it.
    let Some((cursor, position)) = cursor.and_then(|cursor| {
        let is_cursor = |file: &JsonlGeneration| file.identity == cursor.generation_id;
        Some((cursor, generations.iter().position(is_cursor)?))
    }) else {
        return Ok(Settled::default());
    };
    if cursor.journal_path_hash != path_hash {
        return Ok(Settled::default());
    }
    let metadata = read_generation_metadata(transaction)?;
    let mut settled = Settled::default();

    for file in &generations[..position] {
        let record = metadata
            .iter()
            .find(|record| record.generation_id == file.identity);
        // That it was to be deleted does not say that it is still the same file.
        if record.is_some_and(|record| record.lifecycle == GenerationLifecycle::Pruned)
            || ends_with_a_recorded_event(transaction, file)?
        {
            continue;
        }
        // Only this can be what an earlier release passed over. With origins it was
        // changed, or it is a new file with the identity of a deleted one.
        let was_passed_over = record
            .is_some_and(|record| record.lifecycle == GenerationLifecycle::Present)
            && !has_origins(transaction, &file.identity)?;
        let told = format!("{UNREAD_LOG}{}", file.identity);
        let length = open_pinned_read(&file.path)
            .map_err(|error| storage_error("open JSONL generation", error))?
            .length()
            .to_string();
        let sql = "SELECT EXISTS(SELECT 1 FROM meta WHERE key = ?1 AND value = ?2)";
        if was_passed_over
            && transaction
                .query_row(sql, params![told, length], |row| row.get::<_, bool>(0))
                .map_err(|error| storage_error("read what was told", error))?
        {
            continue;
        }
        if let Some(payloads) = stored_records(transaction, file) {
            // With places of a deleted file, it would be compared in full each time.
            forget_origins(transaction, &file.identity)?;
            for payload in &payloads {
                insert_payload_transaction(transaction, payload, &[])?;
            }
            continue;
        }
        let name = file_name(&file.path);
        if !was_passed_over {
            return Err(storage_message(format!(
                "{name} sorts before the log last read, but not all of it was read. Set a new delivery.outbox_path to send all logs. If you move it away, its unread events are never sent"
            )));
        }
        // It has been so since an earlier release, so it does not stop delivery now.
        transaction
            .execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![told, length],
            )
            .map_err(|error| storage_error("record what was told", error))?;
        settled.unread.push(name);
    }
    forget_what_was_told(transaction, &generations[..position])?;

    // A file system can give a new file the identity of a deleted one.
    let reused = generations[position + 1..].iter().filter(|file| {
        metadata.iter().any(|record| {
            record.generation_id == file.identity
                && record.journal_path_hash == path_hash
                && record.lifecycle == GenerationLifecycle::Pruned
        })
    });
    let reused = reused.collect::<Vec<_>>();
    if !reused.is_empty() {
        let mut file = open_pinned_read(&generations[position].path)
            .map_err(|error| storage_error("open JSONL cursor generation", error))?;
        verify_cursor_against_file(cursor, &mut file)?;
    }
    // What was read from a deleted file with the same identity is not in this one. An
    // interrupted prune keeps its origins, which protect the file.
    for file in &generations[position + 1..] {
        if metadata.iter().any(|record| {
            record.generation_id == file.identity
                && record.lifecycle == GenerationLifecycle::PrunePending
        }) {
            continue;
        }
        forget_origins(transaction, &file.identity)?;
    }
    for file in reused {
        transaction
            .execute(
                "UPDATE journal_generations
                 SET lifecycle = 'present', pruned_at = NULL, observed_at = ?1
                 WHERE generation_id = ?2",
                params![unix_seconds(), file.identity],
            )
            .map_err(|error| storage_error("record a new log", error))?;
    }

    for record in metadata.iter().filter(|record| {
        record.lifecycle == GenerationLifecycle::Present
            && record.journal_path_hash == path_hash
            && generations
                .iter()
                .all(|file| file.identity != record.generation_id)
    }) {
        // The cursor leaves a file only at its end, and only for a later one. So a file
        // that events came from and that it is not in was read completely.
        if has_origins(transaction, &record.generation_id)? {
            transaction
                .execute(
                    "UPDATE journal_generations SET lifecycle = 'pruned', pruned_at = ?1
                     WHERE generation_id = ?2",
                    params![unix_seconds(), record.generation_id],
                )
                .map_err(|error| storage_error("record a deleted log", error))?;
            settled.deleted += 1;
        }
    }
    Ok(settled)
}

/// Drop all that is known of log files, but not what was read from them.
fn forget_logs(transaction: &Transaction<'_>) -> Result<(), Box<dyn std::error::Error>> {
    transaction
        .execute_batch(&format!(
            "DELETE FROM ingest_cursor;
             DELETE FROM event_origins;
             DELETE FROM journal_generations;
             DELETE FROM meta WHERE key GLOB '{UNREAD_LOG}*';"
        ))
        .map_err(|error| storage_error("forget the logs", error))
}

fn forget_origins(
    transaction: &Transaction<'_>,
    generation_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    transaction
        .execute(
            "DELETE FROM event_origins WHERE generation_id = ?1",
            params![generation_id],
        )
        .map(|_| ())
        .map_err(|error| storage_error("forget the origins of a deleted log", error))
}

/// Drop the notes of files that are gone, or whose identity a later file has.
fn forget_what_was_told(
    transaction: &Transaction<'_>,
    before_cursor: &[JsonlGeneration],
) -> Result<(), Box<dyn std::error::Error>> {
    let told_error = |error| storage_error("forget what was told", error);
    let told = transaction
        .prepare("SELECT key FROM meta WHERE key GLOB ?1")
        .and_then(|mut statement| {
            statement
                .query_map(params![format!("{UNREAD_LOG}*")], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(told_error)?;
    for key in told {
        let identity = key.trim_start_matches(UNREAD_LOG);
        if before_cursor.iter().all(|file| file.identity != identity) {
            transaction
                .execute("DELETE FROM meta WHERE key = ?1", params![key])
                .map_err(told_error)?;
        }
    }
    Ok(())
}

/// The files whose names show that one before them is gone: each rotation takes the
/// next counter of its day, or starts a later day. A release that took free counters
/// again leaves gaps too, so a file of which every record is stored is none of them.
fn names_after_a_gap(
    connection: &Connection,
    log_path: &Path,
    files: &[JsonlGeneration],
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let rotated = files.iter().filter(|file| !file.is_active);
    let rotated = rotated.collect::<Vec<_>>();
    if rotated.len() < 2 {
        return Ok(Vec::new());
    }
    let (stem, extension) = journal::rotation_components(log_path)?;
    let name = |file: &JsonlGeneration| {
        journal::parse_rotated_name(file.path.file_name()?.to_str()?, &stem, &extension)
    };
    let mut names = Vec::new();
    for pair in rotated.windows(2) {
        let (Some((day, counter)), Some((next_day, next_counter))) = (name(pair[0]), name(pair[1]))
        else {
            continue;
        };
        let follows = if next_day == day {
            counter.checked_add(1) == Some(next_counter)
        } else {
            next_day > day && next_counter == 0
        };
        if !follows && stored_records(connection, pair[1]).is_none() {
            names.push(file_name(&pair[1].path));
        }
    }
    Ok(names)
}

/// The records of a file if the outbox holds each of them, from whatever file.
fn stored_records(
    connection: &Connection,
    file: &JsonlGeneration,
) -> Option<Vec<Event3DurablePayload>> {
    let progress = read_generation(file).ok()?;
    let is_stored = matches!(all_are_stored(connection, &progress.payloads), Ok(true));
    (progress.complete && is_stored).then_some(progress.payloads)
}

fn read_generation(
    file: &JsonlGeneration,
) -> Result<GenerationProgress, Box<dyn std::error::Error>> {
    #[cfg(test)]
    GENERATIONS_READ.set(GENERATIONS_READ.get() + 1);
    let bytes = open_pinned_read(&file.path)
        .and_then(|mut file| file.snapshot())
        .map_err(|error| storage_error("read JSONL generation", error))?;
    let snapshot = JournalSnapshot {
        name: file_name(&file.path),
        identity: file.identity.clone(),
        bytes,
    };
    parse_generation(&snapshot, 0)
}

/// Whether the last record of this file is stored and was read from this very place, and
/// nothing was read behind it. Then nothing was added, and what is before it was read. It does not show
/// that something before it was replaced by as many other bytes; pruning compares every
/// record and leaves such a file.
fn ends_with_a_recorded_event(
    connection: &Connection,
    file: &JsonlGeneration,
) -> Result<bool, Box<dyn std::error::Error>> {
    let read_error = |error| storage_error("read the end of a JSONL generation", error);
    let mut opened = open_pinned_read(&file.path).map_err(read_error)?;
    let length = opened.length();
    let mut size = 16 * 1024;
    let (offset, line) = loop {
        let start = length.saturating_sub(size);
        let mut end = opened
            .read_range(start, (length - start) as usize)
            .map_err(read_error)?;
        if end.pop() != Some(b'\n') {
            return Ok(false);
        }
        match end.iter().rposition(|byte| *byte == b'\n') {
            Some(before) => break (start + before as u64 + 1, end.split_off(before + 1)),
            None if start == 0 => break (0, end),
            None if size > EVENT3_MAX_INPUT_BYTES as u64 => return Ok(false),
            None => size *= 8,
        }
    };
    let Ok(payload) = canonical_payload_from_bytes(&line) else {
        return Ok(false);
    };
    let was_read = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM event_origins
             WHERE event_id = ?1 AND generation_id = ?2 AND byte_offset = ?3)
             AND NOT EXISTS(SELECT 1 FROM event_origins
             WHERE generation_id = ?2 AND byte_offset > ?3)",
            params![payload.event_id, file.identity, offset as i64],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|error| storage_error("read the origins of a log", error))?;
    Ok(was_read && matches!(event_is_already_stored(connection, &payload), Ok(true)))
}

/// Whether any event was read from this file.
fn has_origins(
    connection: &Connection,
    generation_id: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM event_origins WHERE generation_id = ?1)",
            params![generation_id],
            |row| row.get(0),
        )
        .map_err(|error| storage_error("read the origins of a log", error))
}

#[cfg(test)]
thread_local! {
    /// How many log files were read in full.
    static GENERATIONS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOGS_SETTLED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Ingest form: validate, then record every unrecorded generation as present
/// in the caller's transaction.
fn ensure_generation_metadata(
    transaction: &Transaction<'_>,
    path_hash: &str,
    generations: &[JsonlGeneration],
) -> Result<(), Box<dyn std::error::Error>> {
    let persisted = validate_generation_metadata(transaction, path_hash, generations)?;
    for generation in generations {
        if persisted.contains(&generation.identity) {
            continue;
        }
        transaction
            .execute(
                "INSERT INTO journal_generations
                 (generation_id, journal_path_hash, observed_at, lifecycle, pruned_at)
                 VALUES (?1, ?2, ?3, 'present', NULL)",
                params![generation.identity, path_hash, unix_seconds()],
            )
            .map_err(|error| storage_error("insert generation metadata", error))?;
    }
    Ok(())
}

fn query_pending_capacity(
    connection: &Connection,
) -> Result<CapacityUsage, Box<dyn std::error::Error>> {
    let (events, bytes) = connection
        .query_row(
            &format!(
                "{} SELECT COUNT(*), COALESCE(SUM(length(events.payload)), 0)
                 FROM events
                 WHERE event_id IN (
                     SELECT event_id FROM counted CROSS JOIN deliveries
                     WHERE sink_id = id AND state IN ('pending', 'blocked')
                       AND deliveries.rowid > after
                 )",
                resting::COUNTED
            ),
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(|error| storage_error("calculate pending capacity", error))?;
    let events = u64::try_from(events)
        .map_err(|_| storage_message("durable pending event count is invalid"))?;
    let bytes = u64::try_from(bytes)
        .map_err(|_| storage_message("durable pending byte count is invalid"))?;
    Ok(CapacityUsage { events, bytes })
}

fn capacity_exceeded_error(
    limit_kind: &str,
    current: u64,
    projected: u64,
    limit: u64,
) -> Box<dyn std::error::Error> {
    let mut error = DeliveryError::new(
        DeliveryErrorClass::DurableStorage,
        0,
        format!(
            "durable capacity exceeded: limit_kind={limit_kind} current={current} projected={projected} limit={limit}"
        ),
    );
    error.queue_is_full = true;
    Box::new(error)
}

fn inspect_unread_jsonl_capacity(
    connection: &Connection,
    generations: &[JsonlGeneration],
    cursor: Option<&IngestCursor>,
    namespace: &str,
    path_hash: &str,
    max_scan_bytes: u64,
) -> Result<CapacityInspection, Box<dyn std::error::Error>> {
    let namespace = bounded_cursor_text(namespace, "journal namespace")?;
    let path_hash = validate_journal_path_hash(path_hash)?;
    validate_observed_generations(generations)?;

    let (start_index, start_offset) = match cursor {
        None => (0, 0),
        Some(cursor) => {
            if cursor.journal_namespace != namespace {
                return Err(storage_message(
                    "durable ingest cursor journal namespace is invalid",
                ));
            }
            if cursor.journal_path_hash != path_hash {
                return Err(storage_message(
                    "durable ingest cursor belongs to a different JSONL journal",
                ));
            }
            let matches = generations
                .iter()
                .enumerate()
                .filter(|(_, generation)| generation.identity == cursor.generation_id)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let Some(&index) = matches.first() else {
                return Err(storage_message(
                    "durable ingest cursor generation cannot be identified safely",
                ));
            };
            if matches.len() != 1 {
                return Err(storage_message(
                    "durable ingest cursor generation identity is ambiguous",
                ));
            }
            (index, cursor.byte_offset)
        }
    };

    if start_index >= generations.len() {
        if cursor.is_some() {
            return Err(storage_message(
                "durable ingest cursor generation is invalid",
            ));
        }
        return Ok(CapacityInspection::default());
    }

    let mut inspection = CapacityInspection::default();
    let mut seen_payloads = BTreeMap::new();
    let mut scanned_bytes = 0_u64;
    for (index, generation) in generations.iter().enumerate().skip(start_index) {
        let expected_identity = bounded_cursor_text(&generation.identity, "generation identity")?;
        let identity_before = stable_file_identity(&generation.path)
            .map_err(|error| storage_error("identify JSONL generation", error))?;
        if identity_before != expected_identity {
            return Err(storage_message(
                "durable JSONL generation identity changed during inspection",
            ));
        }
        let mut file = open_pinned_read(&generation.path)
            .map_err(|error| storage_error("open JSONL generation", error))?;
        let identity_opened = stable_file_identity(&generation.path)
            .map_err(|error| storage_error("identify JSONL generation", error))?;
        if identity_opened != expected_identity {
            return Err(storage_message(
                "durable JSONL generation identity changed during inspection",
            ));
        }

        let offset = if index == start_index {
            start_offset
        } else {
            0
        };
        if let Some(cursor) = cursor.filter(|_| index == start_index) {
            verify_cursor_against_file(cursor, &mut file)?;
        }
        let is_last = index + 1 == generations.len();
        scan_jsonl_generation_capacity(CapacityScanContext {
            connection,
            file: &mut file,
            start_offset: offset,
            is_last_generation: is_last,
            seen_payloads: &mut seen_payloads,
            scanned_bytes: &mut scanned_bytes,
            inspection: &mut inspection,
            max_scan_bytes,
        })?;

        let identity_after = stable_file_identity(&generation.path)
            .map_err(|error| storage_error("identify JSONL generation", error))?;
        if identity_after != expected_identity {
            return Err(storage_message(
                "durable JSONL generation changed during inspection",
            ));
        }
    }
    inspection.payloads = seen_payloads;
    Ok(inspection)
}

fn verify_cursor_against_file(
    cursor: &IngestCursor,
    file: &mut PinnedFile,
) -> Result<(), Box<dyn std::error::Error>> {
    let length = file.length();
    let offset = cursor.byte_offset;
    if offset > length || cursor.observed_length < offset {
        return Err(storage_message(TRUNCATED_LOG));
    }
    if offset > 0 {
        let previous = file
            .read_range(offset - 1, 1)
            .map_err(|error| storage_error("verify JSONL cursor boundary", error))?;
        if previous.as_slice() != b"\n" {
            return Err(storage_message(CURSOR_IN_A_LINE));
        }
    }

    let integrity_window = u64::try_from(CURSOR_INTEGRITY_WINDOW)
        .map_err(|_| storage_message("durable ingest cursor integrity window is too large"))?;
    let expected_window_start = offset.saturating_sub(integrity_window);
    if cursor.window_start != expected_window_start || cursor.window_start > offset {
        return Err(storage_message(
            "durable ingest cursor integrity window is invalid",
        ));
    }
    let prefix_end = offset.min(integrity_window);
    let prefix_hash = hash_file_range(file, 0, prefix_end)?;
    let window_hash = hash_file_range(file, cursor.window_start, offset)?;
    if prefix_hash != cursor.prefix_hash || window_hash != cursor.window_hash {
        return Err(storage_message(CHANGED_LOG));
    }
    Ok(())
}

fn hash_file_range(
    file: &mut PinnedFile,
    start: u64,
    end: u64,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let integrity_window = u64::try_from(CURSOR_INTEGRITY_WINDOW)
        .map_err(|_| storage_message("durable ingest cursor integrity window is too large"))?;
    if end < start || end - start > integrity_window {
        return Err(storage_message(
            "durable ingest cursor integrity range is invalid",
        ));
    }
    let length = usize::try_from(end - start)
        .map_err(|_| storage_message("durable ingest cursor integrity range is too large"))?;
    let bytes = if length == 0 {
        Vec::new()
    } else {
        file.read_range(start, length)
            .map_err(|error| storage_error("read JSONL cursor integrity range", error))?
    };
    Ok(Sha256::digest(&bytes).into())
}

struct CapacityScanContext<'a> {
    connection: &'a Connection,
    file: &'a mut PinnedFile,
    start_offset: u64,
    is_last_generation: bool,
    seen_payloads: &'a mut BTreeMap<String, Vec<u8>>,
    scanned_bytes: &'a mut u64,
    inspection: &'a mut CapacityInspection,
    max_scan_bytes: u64,
}

fn scan_jsonl_generation_capacity(
    context: CapacityScanContext<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let CapacityScanContext {
        connection,
        file,
        start_offset,
        is_last_generation,
        seen_payloads,
        scanned_bytes,
        inspection,
        max_scan_bytes,
    } = context;
    let length = file.length();
    if start_offset > length {
        return Err(storage_message(
            "durable ingest cursor points past the JSONL generation",
        ));
    }
    let read_chunk_size = u64::try_from(CAPACITY_READ_CHUNK_BYTES)
        .map_err(|_| storage_message("bounded JSONL capacity read is too large"))?;
    let max_scan_bytes_u64 = max_scan_bytes;
    let max_scan_bytes = usize::try_from(max_scan_bytes_u64)
        .map_err(|_| storage_message("durable JSONL capacity scan bound is too large"))?;
    let mut offset = start_offset;
    let mut line = Vec::with_capacity(CAPACITY_READ_CHUNK_BYTES);
    let mut line_start = start_offset;
    let name = file_name(file.path());
    while offset < length {
        let remaining = length - offset;
        let read_length = usize::try_from(remaining.min(read_chunk_size))
            .map_err(|_| storage_message("bounded JSONL capacity read is too large"))?;
        let chunk = file
            .read_range(offset, read_length)
            .map_err(|error| storage_error("read JSONL capacity range", error))?;
        *scanned_bytes =
            scanned_bytes
                .checked_add(u64::try_from(read_length).map_err(|_| {
                    storage_message("durable JSONL capacity read length is too large")
                })?)
                .ok_or_else(|| storage_message("durable JSONL capacity scan overflow"))?;
        if *scanned_bytes > max_scan_bytes_u64 {
            return Err(storage_message(
                "durable JSONL capacity scan exceeds the bounded inspection range",
            ));
        }

        for byte in chunk {
            if byte == b'\n' {
                if line.last() == Some(&b'\r') {
                    return Err(storage_message(
                        "canonical JSONL uses an invalid line ending",
                    ));
                }
                account_unread_payload(
                    connection,
                    &line,
                    (&name, line_start),
                    seen_payloads,
                    &mut inspection.base,
                )?;
                line_start += line.len() as u64 + 1;
                line.clear();
            } else {
                let next_length = line
                    .len()
                    .checked_add(1)
                    .ok_or_else(|| storage_message("durable JSONL line length overflow"))?;
                if next_length > max_scan_bytes {
                    return Err(storage_message(
                        "durable JSONL record exceeds the bounded inspection range",
                    ));
                }
                line.push(byte);
            }
        }
        offset =
            offset
                .checked_add(u64::try_from(read_length).map_err(|_| {
                    storage_message("durable JSONL capacity read offset is too large")
                })?)
                .ok_or_else(|| storage_message("durable JSONL capacity offset overflow"))?;
    }

    if !line.is_empty() && !is_last_generation {
        return Err(storage_message(format!(
            "malformed non-tail canonical JSONL record: {} ends with {} unknown bytes. Stop Telltale, copy it, then cut the original to its first {} bytes",
            file.path().file_name().unwrap_or_default().display(),
            line.len(),
            length - line.len() as u64
        )));
    }
    Ok(())
}

fn account_unread_payload(
    connection: &Connection,
    bytes: &[u8],
    (name, start): (&str, u64),
    seen_payloads: &mut BTreeMap<String, Vec<u8>>,
    usage: &mut CapacityUsage,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = canonical_payload_from_bytes(bytes)
        .map_err(|_| damaged_line(name, &format!("byte {start}")))?;
    if event_is_already_stored(connection, &payload)? {
        return Ok(());
    }
    if let Some(previous) = seen_payloads.get(&payload.event_id) {
        if previous != &payload.bytes {
            return Err(payload_collision_error());
        }
        return Ok(());
    }
    seen_payloads.insert(payload.event_id.clone(), payload.bytes.clone());

    usage.events = usage
        .events
        .checked_add(1)
        .ok_or_else(|| storage_message("durable capacity event count overflow"))?;
    usage.bytes = usage
        .bytes
        .checked_add(
            u64::try_from(payload.bytes.len())
                .map_err(|_| storage_message("durable capacity byte count is too large"))?,
        )
        .ok_or_else(|| storage_message("durable capacity byte count overflow"))?;
    Ok(())
}

fn event_is_already_stored(
    connection: &Connection,
    payload: &Event3DurablePayload,
) -> Result<bool, Box<dyn std::error::Error>> {
    let row = connection
        .query_row(
            "SELECT payload_hash, length(payload), payload = ?2
             FROM events WHERE event_id = ?1",
            params![&payload.event_id, &payload.bytes],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|error| storage_error("check existing JSONL event", error))?;
    let Some((stored_hash, stored_length, same_bytes)) = row else {
        return Ok(false);
    };
    let payload_length = u64::try_from(payload.bytes.len())
        .map_err(|_| storage_message("durable payload length is too large"))?;
    let stored_hash: [u8; 32] = stored_hash
        .as_slice()
        .try_into()
        .map_err(|_| storage_message("stored payload hash has an invalid length"))?;
    if stored_length < 0
        || u64::try_from(stored_length).ok() != Some(payload_length)
        || stored_hash != payload.hash
    {
        return Err(payload_collision_error());
    }
    match same_bytes {
        0 => Err(payload_collision_error()),
        1 => Ok(true),
        _ => Err(storage_message(
            "stored event payload comparison is invalid",
        )),
    }
}

fn insert_payload_transaction(
    transaction: &Transaction<'_>,
    payload: &Event3DurablePayload,
    sink_ids: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    match (&payload.generation_id, payload.generation_offset) {
        (Some(generation_id), Some(_)) => {
            bounded_cursor_text(generation_id, "generation identity")?;
        }
        (None, None) => {}
        _ => {
            return Err(storage_message("durable event provenance is incomplete"));
        }
    }
    let existing = transaction
        .query_row(
            "SELECT payload, payload_hash FROM events WHERE event_id = ?1",
            params![&payload.event_id],
            |row| {
                let bytes = row.get::<_, Vec<u8>>(0)?;
                let hash = row.get::<_, Vec<u8>>(1)?;
                Ok((bytes, hash))
            },
        )
        .optional()
        .map_err(|error| storage_error("read existing event", error))?;

    let mut is_known = false;
    match existing {
        Some((stored_bytes, stored_hash)) => {
            if stored_bytes != payload.bytes {
                return Err(payload_collision_error());
            }
            let stored_hash: [u8; 32] = stored_hash
                .as_slice()
                .try_into()
                .map_err(|_| storage_message("stored payload hash has an invalid length"))?;
            if stored_hash != payload.hash {
                return Err(storage_message(
                    "stored payload hash does not match its bytes",
                ));
            }
            is_known = true;
        }
        None => {
            transaction
                .execute(
                    "INSERT INTO events (event_id, payload, payload_hash, created_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        &payload.event_id,
                        &payload.bytes,
                        payload.hash.as_slice(),
                        unix_seconds(),
                    ],
                )
                .map_err(|error| storage_error("insert event", error))?;
        }
    }

    let now = unix_seconds();
    if let (Some(generation_id), Some(generation_offset)) =
        (&payload.generation_id, payload.generation_offset)
    {
        transaction
            .execute(
                "INSERT OR IGNORE INTO event_origins
                 (event_id, generation_id, byte_offset)
                 VALUES (?1, ?2, ?3)",
                params![
                    &payload.event_id,
                    generation_id,
                    i64::try_from(generation_offset)
                        .map_err(|_| storage_message("durable event offset is too large"))?,
                ],
            )
            .map_err(|error| storage_error("insert event provenance", error))?;
    }
    // Its deliveries came with it, for the sinks there were. One that was added since
    // gets only what comes.
    if is_known {
        return Ok(());
    }
    // A delivery-failure alert is an operational signal, not durable delivery
    // work for the sink whose failure it describes. Keeping it out of the
    // per-sink queue prevents an unavailable sink from generating an
    // alert-of-alert on every subsequent dispatch cycle. The canonical event
    // and its JSONL origin remain durable and capacity-admitted; healthy sinks
    // receive the one-time follow-up through SinkSet::deliver_alerts.
    if is_delivery_failure_alert_payload(&payload.bytes) {
        return Ok(());
    }
    for sink_id in sink_ids {
        transaction
            .execute(
                "INSERT OR IGNORE INTO deliveries
                 (event_id, sink_id, state, attempt_count, next_attempt_at,
                  last_error_class, last_error_status, updated_at)
                 VALUES (?1, ?2, 'pending', 0, NULL, NULL, NULL, ?3)",
                params![&payload.event_id, sink_id, now],
            )
            .map_err(|error| storage_error("insert delivery state", error))?;
        transaction
            .execute(
                "INSERT OR IGNORE INTO sink_health
                 (sink_id, last_success_at, last_error_at, last_error_class, last_error_status)
                 VALUES (?1, NULL, NULL, NULL, NULL)",
                params![sink_id],
            )
            .map_err(|error| storage_error("insert sink health", error))?;
    }
    Ok(())
}

fn build_reconciliation_plan(
    snapshots: &[JournalSnapshot],
    current_cursor: Option<&IngestCursor>,
    namespace: &str,
    path_hash: &str,
) -> Result<ReconciliationPlan, Box<dyn std::error::Error>> {
    let (start_index, start_offset) = match current_cursor {
        None => (0, 0),
        Some(cursor) => {
            if cursor.journal_namespace != namespace {
                return Err(storage_message(
                    "durable ingest cursor journal namespace is invalid",
                ));
            }
            if cursor.journal_path_hash != path_hash {
                return Err(storage_message(
                    "durable ingest cursor belongs to a different JSONL journal",
                ));
            }
            let matches = snapshots
                .iter()
                .enumerate()
                .filter(|(_, snapshot)| snapshot.identity == cursor.generation_id)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let Some(&index) = matches.first() else {
                return Err(storage_message(
                    "durable ingest cursor generation cannot be identified safely",
                ));
            };
            if matches.len() != 1 {
                return Err(storage_message(
                    "durable ingest cursor generation identity is ambiguous",
                ));
            }
            verify_cursor_against_snapshot(cursor, &snapshots[index])?;
            (
                index,
                usize::try_from(cursor.byte_offset)
                    .map_err(|_| storage_message("durable ingest cursor offset is invalid"))?,
            )
        }
    };

    if start_index >= snapshots.len() {
        return Err(storage_message(
            "durable ingest cursor generation is invalid",
        ));
    }

    let mut payloads = Vec::new();
    let mut ingested_bytes = 0_usize;
    let mut final_index = start_index;
    let mut final_offset = start_offset;
    // A cursor of an older release can count an unfinished last line as seen.
    let mut advance =
        current_cursor.is_none_or(|cursor| cursor.observed_length != cursor.byte_offset);
    let mut unfinished = None;

    for (index, snapshot) in snapshots.iter().enumerate().skip(start_index) {
        let offset = if index == start_index {
            start_offset
        } else {
            0
        };
        let progress = parse_generation(snapshot, offset)?;
        ingested_bytes = ingested_bytes
            .checked_add(
                progress
                    .payloads
                    .iter()
                    .map(|payload| payload.bytes.len())
                    .sum(),
            )
            .ok_or_else(|| storage_message("durable ingest byte count overflow"))?;
        advance |=
            !progress.payloads.is_empty() || progress.next_offset != offset || index != start_index;
        payloads.extend(progress.payloads);
        final_index = index;
        final_offset = progress.next_offset;
        if !progress.complete {
            unfinished = Some(index);
            break;
        }
    }

    let cursor = if advance {
        Some(make_cursor(
            namespace,
            path_hash,
            &snapshots[final_index],
            final_offset,
        )?)
    } else {
        None
    };
    Ok(ReconciliationPlan {
        payloads,
        cursor,
        advance,
        ingested_bytes,
        unfinished: unfinished.map(|index| (index, final_offset as u64)),
    })
}

/// A line in the middle that is no record. Says what to do without what is in it.
fn damaged_line(name: &str, place: &str) -> Box<dyn std::error::Error> {
    storage_message(format!(
        "malformed JSONL record: {name} {place} is damaged or empty. Stop Telltale, copy the file, delete only this line in the file itself. A new outbox does not help"
    ))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn parse_generation(
    snapshot: &JournalSnapshot,
    offset: usize,
) -> Result<GenerationProgress, Box<dyn std::error::Error>> {
    if offset > snapshot.bytes.len() {
        return Err(storage_message(
            "durable ingest cursor points past the JSONL generation",
        ));
    }
    if offset > 0 && snapshot.bytes.get(offset - 1) != Some(&b'\n') {
        return Err(storage_message(CURSOR_IN_A_LINE));
    }

    let mut cursor = offset;
    let mut payloads = Vec::new();
    while cursor < snapshot.bytes.len() {
        let Some(relative_end) = snapshot.bytes[cursor..]
            .iter()
            .position(|byte| *byte == b'\n')
        else {
            // A non-newline-terminated final record is intentionally left for
            // a later reconciliation after the writer completes it.
            return Ok(GenerationProgress {
                next_offset: cursor,
                complete: false,
                payloads,
            });
        };
        let end = cursor
            .checked_add(relative_end)
            .ok_or_else(|| storage_message("JSONL line offset overflow"))?;
        let line = &snapshot.bytes[cursor..end];
        if line.last() == Some(&b'\r') {
            return Err(storage_message(
                "canonical JSONL uses an invalid line ending",
            ));
        }
        let mut payload = canonical_payload_from_bytes(line).map_err(|_| {
            let before = &snapshot.bytes[..cursor];
            let number = before.iter().filter(|byte| **byte == b'\n').count() + 1;
            damaged_line(&snapshot.name, &format!("line {number}"))
        })?;
        payload.generation_id = Some(snapshot.identity.clone());
        payload.generation_offset = Some(
            u64::try_from(cursor)
                .map_err(|_| storage_message("durable event offset is too large"))?,
        );
        payloads.push(payload);
        cursor = end
            .checked_add(1)
            .ok_or_else(|| storage_message("JSONL line offset overflow"))?;
    }
    Ok(GenerationProgress {
        next_offset: cursor,
        complete: true,
        payloads,
    })
}

fn make_cursor(
    namespace: &str,
    path_hash: &str,
    snapshot: &JournalSnapshot,
    offset: usize,
) -> Result<IngestCursor, Box<dyn std::error::Error>> {
    let byte_offset = u64::try_from(offset)
        .map_err(|_| storage_message("durable ingest cursor offset is too large"))?;
    let window_start = offset.saturating_sub(CURSOR_INTEGRITY_WINDOW);
    let prefix_end = offset.min(CURSOR_INTEGRITY_WINDOW);
    let prefix_hash: [u8; 32] = Sha256::digest(&snapshot.bytes[..prefix_end]).into();
    let window_hash: [u8; 32] = Sha256::digest(&snapshot.bytes[window_start..offset]).into();
    Ok(IngestCursor {
        journal_namespace: bounded_cursor_text(namespace, "journal namespace")?,
        journal_path_hash: bounded_cursor_text(path_hash, "journal path hash")?,
        generation_id: bounded_cursor_text(&snapshot.identity, "generation identity")?,
        byte_offset,
        // What follows the last line end is no record. It must not count as seen, or
        // an older release takes its removal for lost records.
        observed_length: byte_offset,
        window_start: u64::try_from(window_start)
            .map_err(|_| storage_message("durable ingest window offset is too large"))?,
        prefix_hash,
        window_hash,
    })
}

fn verify_cursor_against_snapshot(
    cursor: &IngestCursor,
    snapshot: &JournalSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    let offset = usize::try_from(cursor.byte_offset)
        .map_err(|_| storage_message("durable ingest cursor offset is invalid"))?;
    let observed_length = usize::try_from(cursor.observed_length)
        .map_err(|_| storage_message("durable ingest cursor length is invalid"))?;
    let window_start = usize::try_from(cursor.window_start)
        .map_err(|_| storage_message("durable ingest cursor integrity window is invalid"))?;
    if offset > snapshot.bytes.len() || observed_length < offset {
        return Err(storage_message(TRUNCATED_LOG));
    }
    if offset > 0 && snapshot.bytes.get(offset - 1) != Some(&b'\n') {
        return Err(storage_message(CURSOR_IN_A_LINE));
    }
    let expected_window_start = offset.saturating_sub(CURSOR_INTEGRITY_WINDOW);
    if window_start != expected_window_start || window_start > offset {
        return Err(storage_message(
            "durable ingest cursor integrity window is invalid",
        ));
    }
    let prefix_end = offset.min(CURSOR_INTEGRITY_WINDOW);
    let prefix_hash: [u8; 32] = Sha256::digest(&snapshot.bytes[..prefix_end]).into();
    let window_hash: [u8; 32] = Sha256::digest(&snapshot.bytes[window_start..offset]).into();
    if prefix_hash != cursor.prefix_hash || window_hash != cursor.window_hash {
        return Err(storage_message(CHANGED_LOG));
    }
    Ok(())
}

/// Whether a line of the local JSONL holds a record that reconciliation takes.
pub(crate) fn is_canonical_record(line: &[u8]) -> bool {
    canonical_payload_from_bytes(line).is_ok()
}

fn canonical_payload_from_bytes(
    bytes: &[u8],
) -> Result<Event3DurablePayload, Box<dyn std::error::Error>> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| canonical_error(format!("canonical JSONL record is invalid: {error}")))?;
    let event_id = value
        .get("event_id")
        .and_then(Value::as_str)
        .ok_or_else(|| canonical_error("canonical JSONL record has no event ID"))?
        .to_string();
    validate_canonical_event_bytes(bytes, Some(&event_id))?;
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    Ok(Event3DurablePayload {
        event_id,
        bytes: bytes.to_vec(),
        hash,
        generation_id: None,
        generation_offset: None,
    })
}

pub(crate) fn is_delivery_failure_alert_payload(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    value.get("event_type").and_then(Value::as_str) == Some("operational_alert")
        && value.get("check_name").and_then(Value::as_str) == Some("sink_delivery")
}

fn bounded_cursor_text(value: &str, what: &str) -> Result<String, Box<dyn std::error::Error>> {
    if value.is_empty() || value.len() > MAX_CURSOR_TEXT || value.chars().any(char::is_control) {
        return Err(storage_message(format!("durable ingest {what} is invalid")));
    }
    Ok(value.to_string())
}

fn journal_path_hash(path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"telltale-jsonl-journal-v1\0");
    match resolve_journal_path(path) {
        Ok(path) => hasher.update(path.to_string_lossy().as_bytes()),
        Err(absolute) => {
            hasher.update(b"\0journal-path-resolution-failed-v1\0");
            hasher.update(absolute.to_string_lossy().as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn resolve_journal_path(path: &Path) -> Result<PathBuf, PathBuf> {
    let absolute = match std::path::absolute(path) {
        Ok(path) => path,
        Err(_) => return Err(path.to_path_buf()),
    };

    for prefix in absolute.ancestors() {
        let mut resolved = match fs::canonicalize(prefix) {
            Ok(resolved) => resolved,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(_) => return Err(absolute.clone()),
        };
        let Ok(suffix) = absolute.strip_prefix(prefix) else {
            return Err(absolute.clone());
        };
        for component in suffix.components() {
            match component {
                Component::Normal(name) => resolved.push(name),
                Component::CurDir => {}
                Component::ParentDir => {
                    let can_pop = resolved
                        .parent()
                        .is_some_and(|parent| parent != resolved.as_path());
                    if can_pop {
                        let _ = resolved.pop();
                    }
                }
                Component::Prefix(_) | Component::RootDir => return Err(absolute.clone()),
            }
        }
        return Ok(resolved);
    }
    Err(absolute)
}

fn canonical_payload(event: &Event) -> Result<Event3DurablePayload, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    let mut serializer = serde_json::Serializer::new(&mut bytes);
    serialize_event_for_emission(event, &mut serializer)
        .map_err(|error| canonical_error(format!("serialize Event 3.0 payload: {error}")))?;
    validate_canonical_event_bytes(&bytes, Some(&event.event_id))?;
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(Event3DurablePayload {
        event_id: event.event_id.clone(),
        bytes,
        hash,
        generation_id: None,
        generation_offset: None,
    })
}

pub(crate) fn event3_durable_batch(
    events: &[Event],
) -> Result<Event3DurableBatch, Box<dyn std::error::Error>> {
    let mut payloads = Vec::with_capacity(events.len());
    let mut jsonl_bytes = Vec::new();
    for event in events {
        let payload = canonical_payload(event)?;
        jsonl_bytes.extend_from_slice(&payload.bytes);
        jsonl_bytes.push(b'\n');
        payloads.push(payload);
    }
    Ok(Event3DurableBatch {
        payloads,
        jsonl_bytes,
    })
}

fn validate_capacity_limits(limits: CapacityLimits) -> Result<(), Box<dyn std::error::Error>> {
    if limits.max_pending_events == 0 {
        return Err(storage_message(
            "durable max pending event capacity must be greater than zero",
        ));
    }
    if limits.max_pending_bytes == 0 {
        return Err(storage_message(
            "durable max pending byte capacity must be greater than zero",
        ));
    }
    usize::try_from(limits.max_pending_events)
        .map_err(|_| storage_message("durable max pending event capacity is too large"))?;
    usize::try_from(limits.max_pending_bytes)
        .map_err(|_| storage_message("durable max pending byte capacity is too large"))?;
    Ok(())
}

fn validate_capacity_payload(
    payload: &Event3DurablePayload,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_canonical_event_bytes(&payload.bytes, Some(&payload.event_id))?;
    let hash: [u8; 32] = Sha256::digest(&payload.bytes).into();
    if hash != payload.hash {
        return Err(storage_message(
            "prospective durable payload hash does not match its bytes",
        ));
    }
    Ok(())
}

fn validate_canonical_event_bytes(
    bytes: &[u8],
    expected_event_id: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    check_serialized_event_markers(bytes, "outbox-payload", &[])
        .map_err(|error| canonical_error(format!("serialized Event 3.0 check failed: {error}")))?;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| canonical_error(format!("serialized Event 3.0 is invalid: {error}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| canonical_error("serialized Event 3.0 is not an object"))?;

    for field in [
        "schema_version",
        "event_id",
        "telltale_version",
        "timestamp",
        "observed_at",
        "ingested_at",
        "time_source",
        "time_confidence",
        "event_type",
        "severity",
        "client",
        "session_id",
    ] {
        let valid = object
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty());
        if !valid {
            return Err(canonical_error(format!(
                "serialized Event 3.0 is missing required field {field}"
            )));
        }
    }
    if object.get("schema_version").and_then(Value::as_str) != Some(NATIVE_SCHEMA_VERSION) {
        return Err(canonical_error(
            "serialized event has an unsupported schema version",
        ));
    }
    let serialized_event_id = object
        .get("event_id")
        .and_then(Value::as_str)
        .expect("event_id was checked above");
    if !is_native_event_id(serialized_event_id) {
        return Err(canonical_error("serialized event has an invalid event ID"));
    }
    if expected_event_id.is_some_and(|event_id| event_id != serialized_event_id) {
        return Err(canonical_error(
            "serialized event ID does not match its record identity",
        ));
    }
    for field in ["risk_contributions", "tags", "evidence"] {
        if !object.get(field).is_some_and(Value::is_array) {
            return Err(canonical_error(format!(
                "serialized Event 3.0 field {field} is not an array"
            )));
        }
    }
    Ok(())
}

fn is_native_event_id(value: &str) -> bool {
    let Some(uuid) = value.strip_prefix("telltale-") else {
        return false;
    };
    let bytes = uuid.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return false;
    }
    if bytes[14] != b'4' || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b') {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        matches!(index, 8 | 13 | 18 | 23)
            || (*byte >= b'0' && *byte <= b'9')
            || (*byte >= b'a' && *byte <= b'f')
    })
}

fn journal_namespace(connection: &Connection) -> Result<String, Box<dyn std::error::Error>> {
    let value = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'journal_namespace'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| storage_error("read journal namespace", error))?
        .ok_or_else(|| storage_message("outbox journal namespace is missing"))?;
    bounded_cursor_text(&value, "journal namespace")
}

fn ensure_journal_path(
    transaction: &Transaction<'_>,
    path_hash: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let existing = transaction
        .query_row(
            "SELECT value FROM meta WHERE key = 'journal_path_hash'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| storage_error("read journal path identity", error))?;
    match existing {
        Some(existing) if existing != path_hash => Err(storage_message(OTHER_LOG_PATH)),
        Some(_) => Ok(()),
        None => transaction
            .execute(
                "INSERT INTO meta (key, value) VALUES ('journal_path_hash', ?1)",
                params![path_hash],
            )
            .map(|_| ())
            .map_err(|error| storage_error("bind canonical JSONL journal", error)),
    }
}

fn ensure_sink_identities(
    transaction: &Transaction<'_>,
    sink_ids: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    match stored_sink_identities(transaction)? {
        Some(stored) if stored != sink_ids => Err(storage_message(
            "configured durable sink identities changed",
        )),
        Some(_) => Ok(()),
        None => write_meta(transaction, "durable_sink_ids", &sink_ids),
    }
}

/// The sinks of the last scan, sorted by name.
fn stored_sink_identities(
    connection: &Connection,
) -> Result<Option<Vec<String>>, Box<dyn std::error::Error>> {
    let stored = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'durable_sink_ids'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| storage_error("read durable sink identities", error))?;
    stored
        .map(|stored| serde_json::from_str(&stored))
        .transpose()
        .map_err(|_| storage_message("stored durable sink identities are invalid"))
}

fn read_ingest_cursor(
    connection: &Connection,
) -> Result<Option<IngestCursor>, Box<dyn std::error::Error>> {
    let row = connection
        .query_row(
            "SELECT journal_namespace, journal_path_hash, generation_id, byte_offset,
                    observed_length, window_start, prefix_hash, window_hash
             FROM ingest_cursor WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(|error| storage_error("read ingest cursor", error))?;
    let Some((
        journal_namespace,
        journal_path_hash,
        generation_id,
        byte_offset,
        observed_length,
        window_start,
        prefix_hash,
        window_hash,
    )) = row
    else {
        return Ok(None);
    };
    let prefix_hash: [u8; 32] = prefix_hash
        .as_slice()
        .try_into()
        .map_err(|_| storage_message("stored ingest cursor prefix hash is invalid"))?;
    let window_hash: [u8; 32] = window_hash
        .as_slice()
        .try_into()
        .map_err(|_| storage_message("stored ingest cursor window hash is invalid"))?;
    Ok(Some(IngestCursor {
        journal_namespace: bounded_cursor_text(&journal_namespace, "journal namespace")?,
        journal_path_hash: bounded_cursor_text(&journal_path_hash, "journal path hash")?,
        generation_id: bounded_cursor_text(&generation_id, "generation identity")?,
        byte_offset: u64::try_from(byte_offset)
            .map_err(|_| storage_message("stored ingest cursor offset is invalid"))?,
        observed_length: u64::try_from(observed_length)
            .map_err(|_| storage_message("stored ingest cursor length is invalid"))?,
        window_start: u64::try_from(window_start)
            .map_err(|_| storage_message("stored ingest cursor window is invalid"))?,
        prefix_hash,
        window_hash,
    }))
}

fn write_ingest_cursor(
    transaction: &Transaction<'_>,
    cursor: &IngestCursor,
) -> Result<(), Box<dyn std::error::Error>> {
    transaction
        .execute(
            "INSERT INTO ingest_cursor
             (id, journal_namespace, journal_path_hash, generation_id, byte_offset,
              observed_length, window_start, prefix_hash, window_hash, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                 journal_namespace = excluded.journal_namespace,
                 journal_path_hash = excluded.journal_path_hash,
                 generation_id = excluded.generation_id,
                 byte_offset = excluded.byte_offset,
                 observed_length = excluded.observed_length,
                 window_start = excluded.window_start,
                 prefix_hash = excluded.prefix_hash,
                 window_hash = excluded.window_hash,
                 updated_at = excluded.updated_at",
            params![
                &cursor.journal_namespace,
                &cursor.journal_path_hash,
                &cursor.generation_id,
                i64::try_from(cursor.byte_offset)
                    .map_err(|_| storage_message("ingest cursor offset is too large"))?,
                i64::try_from(cursor.observed_length)
                    .map_err(|_| storage_message("ingest cursor length is too large"))?,
                i64::try_from(cursor.window_start)
                    .map_err(|_| storage_message("ingest cursor window is too large"))?,
                cursor.prefix_hash.as_slice(),
                cursor.window_hash.as_slice(),
                unix_seconds(),
            ],
        )
        .map(|_| ())
        .map_err(|error| storage_error("write ingest cursor", error))
}

fn decode_error_class(
    class: Option<&str>,
    status: Option<i64>,
) -> Result<Option<DeliveryErrorClass>, Box<dyn std::error::Error>> {
    let Some(class) = class else {
        if status.is_some() {
            return Err(storage_message("stored error status has no error class"));
        }
        return Ok(None);
    };
    let status = status
        .map(u16::try_from)
        .transpose()
        .map_err(|_| storage_message("stored error status is invalid"))?;
    let value = match class {
        "transport_no_response" if status.is_none() => DeliveryErrorClass::TransportNoResponse,
        "timeout" if status.is_none() => DeliveryErrorClass::Timeout,
        "http_status" => DeliveryErrorClass::HttpStatus {
            status: status.ok_or_else(|| storage_message("HTTP error status is missing"))?,
        },
        "sink_application_rejected" if status.is_none() => {
            DeliveryErrorClass::SinkApplicationRejected
        }
        "sink_application_retryable" if status.is_none() => {
            DeliveryErrorClass::SinkApplicationRetryable
        }
        "sink_response_blocked" if status.is_none() => DeliveryErrorClass::SinkResponseBlocked,
        "authentication_blocked" => DeliveryErrorClass::AuthenticationBlocked {
            status: status.ok_or_else(|| storage_message("authentication status is missing"))?,
        },
        "payload_collision" if status.is_none() => DeliveryErrorClass::PayloadCollision,
        "durable_storage" if status.is_none() => DeliveryErrorClass::DurableStorage,
        "unknown_internal" if status.is_none() => DeliveryErrorClass::UnknownInternal,
        _ => return Err(storage_message("stored delivery error class is invalid")),
    };
    Ok(Some(value))
}

fn encode_error_class(class: Option<DeliveryErrorClass>) -> (Option<&'static str>, Option<u16>) {
    match class {
        None => (None, None),
        Some(DeliveryErrorClass::HttpStatus { status }) => (Some("http_status"), Some(status)),
        Some(DeliveryErrorClass::AuthenticationBlocked { status }) => {
            (Some("authentication_blocked"), Some(status))
        }
        Some(class) => (Some(class.as_str()), None),
    }
}

pub(crate) fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

pub(crate) fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn next_retry_at(now_millis: i64, base_delay_millis: u64, attempt: u32) -> i64 {
    let exponent = attempt.saturating_sub(1).min(31);
    let multiplier = 1_u64 << exponent;
    let delay = base_delay_millis
        .max(1)
        .saturating_mul(multiplier)
        .min(MAX_RETRY_DELAY_MILLIS);
    now_millis.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX))
}

fn payload_collision_error() -> Box<dyn std::error::Error> {
    Box::new(DeliveryError::new(
        DeliveryErrorClass::PayloadCollision,
        0,
        "outbox event identity maps to different canonical payload bytes",
    ))
}

fn delivery_error_from_box(error: Box<dyn std::error::Error>) -> DeliveryError {
    match error.downcast::<DeliveryError>() {
        Ok(error) => *error,
        Err(error) => DeliveryError::new(DeliveryErrorClass::UnknownInternal, 0, error.to_string()),
    }
}

fn canonical_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
    Box::new(DeliveryError::new(
        DeliveryErrorClass::UnknownInternal,
        0,
        PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &message.into()),
    ))
}

#[cfg(test)]
mod tests;
