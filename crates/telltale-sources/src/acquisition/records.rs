//! Acquires a per-record source in passes, so that its values and records are
//! not all in memory at once: the source is read to its end and closed, its
//! records are mapped and counted, and only then are they mapped again,
//! projected and accounted. The two later passes take one record after another
//! (adjacent messages that decide together are projected together).
//!
//! A failure of an earlier pass wins over any failure of a later one, wherever
//! in the source each is. So a source that fails to read, map or count never
//! holds an observation, and what only the whole source tells (its size, its
//! owner, which messages it repeats) is known before the first one is made.
//! Between the passes the values are held compactly (see
//! [`crate::source_read::HeldValues`]).
//!
//! What a record names outside its source, such as a spilled tool result, is
//! read when the record is mapped again: after the source is closed, in source
//! order, and between projections rather than all before the first one.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use telltale_schema::observation::{
    CanonicalObservationV2, MAX_CANONICAL_RETAINED_BYTES, SourceScale,
};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

use super::transcript::{InjectedText, InjectedTexts};
use super::{
    AMBIGUOUS_SESSION_IDENTITY, AccountingBuilder, AcquisitionError, BoundedUnit, CanonicalError,
    Excluded, NativeUnit, QuarantinedUnit, RecordProjection, SessionMetadata, SourceAccess,
    account_unit, ambiguous_sessions, map_canonical_error, map_source_read, unit_tool_calls,
};
use crate::source_read::{HeldValues, SourceReadError, each_jsonl_value};
use crate::sources::claude::native::ClaudeNativeRecord;
use crate::sources::codex::native::CodexNativeRecord;
use crate::sources::envelope::native::EnvelopeRecord;
use crate::sources::pi::native::PiNativeRecord;

/// One adapter's reading of a JSONL source, a value at a time, in two passes
/// over the same values. Both give the same records, except for what the first
/// one finds out for the second.
pub(crate) trait RecordReader: Clone {
    type Record: NativeRecord;

    /// Sees each value while the source is read, before the first pass, and may
    /// empty what no pass reads, so that it is not held for them.
    fn observe(&mut self, _value: &mut Value) {}

    fn read(&mut self, value: &Value) -> Result<Self::Record, SourceReadError>;

    /// Ends the first pass over a source of `bytes` bytes with the checks only
    /// the whole source allows, and prepares the second.
    fn rewind(&mut self, bytes: usize) -> Result<(), SourceReadError>;
}

/// What acquisition reads of one native record of a per-record source.
pub(crate) struct RecordFacts<'a> {
    session_id: Option<&'a str>,
    attestation: &'a Result<SessionMetadata, AcquisitionError>,
    source_sequence: u64,
    kind: RecordKind,
    tool_names: Vec<Option<&'a str>>,
    timestamp: Option<&'a str>,
    texts: &'a [String],
    /// The code of what the record is evaluated without.
    contained: Option<&'static str>,
}

pub(crate) trait NativeRecord {
    fn facts(&self) -> RecordFacts<'_>;

    /// Whether the harness wrote this user message.
    fn injected(&self) -> Option<InjectedText>;

    /// The record's own coordinate, built only to report the record.
    fn native_id(&self) -> String;

    /// Whether the record may be projected together with adjacent records of
    /// which this is true as well.
    fn joins_run(&self) -> bool {
        false
    }

    /// Whether the two adjacent records are known not to be projected
    /// together, though each may be with others.
    fn parts_from(&self, _next: &Self) -> bool {
        false
    }

    /// The session and native ID that locate replaced values.
    fn bounded_coordinates(
        &self,
        _observations: &[CanonicalObservationV2],
    ) -> (Option<String>, String) {
        (self.facts().session_id.map(str::to_owned), self.native_id())
    }
}

impl NativeRecord for ClaudeNativeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            tool_names: self.accounting_tool_names(),
            timestamp: self.timestamp.as_deref(),
            texts: self.contribution_strings(),
            contained: self.contained,
        }
    }

    fn injected(&self) -> Option<InjectedText> {
        self.injected
    }

    fn native_id(&self) -> String {
        self.native_id.clone().unwrap_or_default()
    }
}

impl NativeRecord for CodexNativeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.effective_session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            tool_names: self.accounting_tool_names(),
            timestamp: self.timestamp.as_deref(),
            texts: self.contribution_strings(),
            contained: self.contained,
        }
    }

    fn injected(&self) -> Option<InjectedText> {
        self.injected
    }

    fn native_id(&self) -> String {
        self.quarantine_native_id()
    }

    fn joins_run(&self) -> bool {
        CodexNativeRecord::joins_run(self)
    }

    fn parts_from(&self, next: &Self) -> bool {
        CodexNativeRecord::parts_from(self, next)
    }
}

impl NativeRecord for PiNativeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            tool_names: self.accounting_tool_names(),
            timestamp: self.timestamp.as_deref(),
            texts: self.contribution_strings(),
            contained: self.contained,
        }
    }

    fn injected(&self) -> Option<InjectedText> {
        self.injected
    }

    fn native_id(&self) -> String {
        self.native_id.clone().unwrap_or_default()
    }
}

impl NativeRecord for EnvelopeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            tool_names: self.accounting_tool_names(),
            timestamp: self.source_timestamp.as_deref(),
            texts: self.contribution_strings(),
            contained: self.contained,
        }
    }

    fn injected(&self) -> Option<InjectedText> {
        self.injected
    }

    fn native_id(&self) -> String {
        self.native_id.clone().unwrap_or_default()
    }

    /// As the record's observations report them, which are normalized.
    fn bounded_coordinates(
        &self,
        observations: &[CanonicalObservationV2],
    ) -> (Option<String>, String) {
        let first = observations.first();
        (
            first
                .and_then(CanonicalObservationV2::session_id)
                .map(|id| id.value().to_owned()),
            first
                .and_then(|observation| observation.source().native_id())
                .unwrap_or_default()
                .to_owned(),
        )
    }
}

/// The admitted parts of a per-record source.
pub(super) struct AcquiredRecords {
    pub(super) observations: Vec<CanonicalObservationV2>,
    pub(super) accounting: AccountingBuilder,
    pub(super) quarantined: Vec<QuarantinedUnit>,
    pub(super) bounded: Vec<BoundedUnit>,
    /// Of every record, also one that is quarantined.
    pub(super) injected: InjectedTexts,
}

/// Reads a JSONL source through an adapter's `reader`, counted by what
/// `new_accounting` makes. `project` maps adjacent
/// records and fails if their observations hold more than the given number of
/// retained bytes.
pub(super) fn acquire_jsonl_records<T: RecordReader>(
    source: &Source,
    access: SourceAccess<'_>,
    new_accounting: fn() -> AccountingBuilder,
    mut reader: T,
    project: impl FnMut(&[T::Record], usize) -> Result<RecordProjection, CanonicalError>,
) -> Result<(AcquiredRecords, SourceScale), AcquisitionError> {
    let read_error = |error| map_source_read(error, access);
    let mut values = HeldValues::default();
    let bytes = each_jsonl_value(source, access, |mut value| {
        reader.observe(&mut value);
        values.push(&value);
    })
    .map_err(read_error)?;
    let mut accounting = new_accounting();
    let mut counted = Ok(());
    let mut sessions = Sessions::default();
    let unread = reader.clone();
    for value in values.iter() {
        let record = reader.read(&value).map_err(read_error)?;
        // A failure to map wins, so the rest is still mapped.
        if counted.is_ok() {
            counted = count(&mut accounting, &record, &BTreeSet::new());
            if counted.is_err() {
                accounting = new_accounting();
            }
        }
        sessions.add(record.facts().session_id);
    }
    let ambiguous = sessions.ambiguous();
    if !ambiguous.is_empty() {
        // Rare, and known only now: what was counted took each of these
        // sessions for the one its ID is reported as.
        accounting = new_accounting();
        counted = Ok(());
        let mut reader = unread;
        for value in values.iter() {
            let record = reader.read(&value).map_err(read_error)?;
            counted = count(&mut accounting, &record, &ambiguous);
            if counted.is_err() {
                break;
            }
        }
    }
    reader.rewind(bytes).map_err(read_error)?;
    counted?;
    let scale = SourceScale::for_source_bytes(bytes);
    let limit = scale.apply(MAX_CANONICAL_RETAINED_BYTES);
    let mut run = RecordRun::new(accounting, ambiguous, limit, project);
    for value in values.into_values() {
        let record = reader.read(&value).map_err(read_error)?;
        // Its record holds what is projected of it.
        drop(value);
        run.record(record)?;
    }
    Ok((run.finish()?, scale))
}

/// Counts, projects and accounts native records that are already in memory,
/// given in source order, with at most `limit` retained bytes.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(super) fn acquire_native_records<R: NativeRecord>(
    records: Vec<R>,
    limit: usize,
    project: impl FnMut(&[R], usize) -> Result<RecordProjection, CanonicalError>,
) -> Result<AcquiredRecords, AcquisitionError> {
    let mut accounting = AccountingBuilder::default();
    let mut sessions = Sessions::default();
    for record in &records {
        sessions.add(record.facts().session_id);
    }
    let ambiguous = sessions.ambiguous();
    for record in &records {
        count(&mut accounting, record, &ambiguous)?;
    }
    let mut run = RecordRun::new(accounting, ambiguous, limit, project);
    for record in records {
        run.record(record)?;
    }
    run.finish()
}

/// The distinct session IDs of a source's records.
#[derive(Default)]
struct Sessions(BTreeSet<String>, Option<String>);

impl Sessions {
    fn add(&mut self, id: Option<&str>) {
        // Records of one session mostly follow each other.
        if let Some(id) = id
            && self.1.as_deref() != Some(id)
        {
            if !self.0.contains(id) {
                self.0.insert(id.to_owned());
            }
            self.1 = Some(id.to_owned());
        }
    }

    fn ambiguous(self) -> BTreeSet<String> {
        ambiguous_sessions(self.0.iter().map(|id| Some(&**id)))
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
}

/// Counts a record, outside session scope if its session is `ambiguous`.
fn count(
    accounting: &mut AccountingBuilder,
    record: &impl NativeRecord,
    ambiguous: &BTreeSet<String>,
) -> Result<(), AcquisitionError> {
    let facts = record.facts();
    accounting.record(
        facts.session_id.filter(|id| !ambiguous.contains(*id)),
        facts.attestation,
        &[facts.kind],
        unit_tool_calls(facts.kind, &facts.tool_names),
    )
}

/// Projects and accounts counted records given in source order.
struct RecordRun<R, P> {
    project: P,
    accounting: AccountingBuilder,
    ambiguous: BTreeSet<String>,
    /// The retained bytes that observations may still take.
    remaining: usize,
    observations: Vec<CanonicalObservationV2>,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    injected: InjectedTexts,
    /// The open run of adjacent records that are projected together.
    run: Vec<R>,
    /// The first failure to account a projected record. The records after it
    /// are still projected, because a failure to project wins over it.
    unaccounted: Option<AcquisitionError>,
    /// See [`RecordProjection::contained`].
    unreadable: Option<CanonicalError>,
    /// Whether a record gave an observation.
    readable: bool,
}

impl<R, P> RecordRun<R, P>
where
    R: NativeRecord,
    P: FnMut(&[R], usize) -> Result<RecordProjection, CanonicalError>,
{
    fn new(
        accounting: AccountingBuilder,
        ambiguous: BTreeSet<String>,
        limit: usize,
        project: P,
    ) -> Self {
        Self {
            project,
            accounting,
            ambiguous,
            remaining: limit,
            observations: Vec::new(),
            quarantined: Vec::new(),
            bounded: Vec::new(),
            injected: InjectedTexts::new(),
            run: Vec::new(),
            unaccounted: None,
            unreadable: None,
            readable: false,
        }
    }

    fn record(&mut self, record: R) -> Result<(), AcquisitionError> {
        if let Some(label) = record.injected() {
            let sequence = record.facts().source_sequence;
            self.injected.insert(sequence, label);
        }
        if record.joins_run() {
            if self.run.last().is_some_and(|last| last.parts_from(&record)) {
                self.close_run()?;
            }
            self.run.push(record);
            return Ok(());
        }
        self.close_run()?;
        self.project_records(&[record])
    }

    fn close_run(&mut self) -> Result<(), AcquisitionError> {
        let run = std::mem::take(&mut self.run);
        if run.is_empty() {
            return Ok(());
        }
        self.project_records(&run)
    }

    fn project_records(&mut self, records: &[R]) -> Result<(), AcquisitionError> {
        let mut projection =
            (self.project)(records, self.remaining).map_err(map_canonical_error)?;
        self.readable |= !projection.observations.is_empty();
        if self.unreadable.is_none() {
            self.unreadable = projection.contained.take();
        }
        let retained = projection
            .observations
            .iter()
            .map(CanonicalObservationV2::retained_byte_len)
            .sum::<usize>();
        // Projection holds its observations to the limit it is given.
        self.remaining = self.remaining.saturating_sub(retained);
        if self.unaccounted.is_none()
            && let Err(error) = self.account(records, projection)
        {
            self.unaccounted = Some(error);
            self.observations = Vec::new();
            self.quarantined = Vec::new();
            self.bounded = Vec::new();
        }
        Ok(())
    }

    fn account(
        &mut self,
        records: &[R],
        projection: RecordProjection,
    ) -> Result<(), AcquisitionError> {
        let mut excluded = Excluded::new();
        if !self.ambiguous.is_empty() {
            for facts in records.iter().map(NativeRecord::facts) {
                if facts
                    .session_id
                    .is_some_and(|id| self.ambiguous.contains(id))
                {
                    excluded.insert(facts.source_sequence, (AMBIGUOUS_SESSION_IDENTITY, None));
                }
            }
        }
        excluded.extend(
            projection
                .quarantined
                .iter()
                .map(|unit| (unit.source_sequence, (unit.code, unit.bound))),
        );
        let mut replaced = BTreeMap::<_, Vec<_>>::new();
        for unit in projection.bounded {
            replaced.entry(unit.source_sequence).or_default().push(unit);
        }
        for record in records {
            let facts = record.facts();
            let replaced = replaced.get(&facts.source_sequence);
            let unit = NativeUnit {
                session_id: facts.session_id,
                native_id: || record.native_id(),
                source_sequence: facts.source_sequence,
                kind: facts.kind,
                tool_names: facts.tool_names,
                timestamp: facts.timestamp,
                texts: facts.texts,
                replaced: replaced.is_some(),
            };
            if account_unit(
                &mut self.accounting,
                &mut excluded,
                &mut self.quarantined,
                unit,
            )? {
                self.bounded
                    .extend(replaced.into_iter().flatten().map(|replaced| {
                        let (session_id, native_id) =
                            record.bounded_coordinates(&projection.observations);
                        BoundedUnit::new(session_id, native_id, replaced.clone())
                    }));
                self.quarantined
                    .extend(facts.contained.map(|code| QuarantinedUnit {
                        session_id: facts.session_id.map(str::to_owned),
                        native_id: record.native_id(),
                        source_sequence: facts.source_sequence,
                        code,
                        bound: None,
                    }));
            }
        }
        // A record that accounting refused leaves its observations out, but
        // they were part of the retained budget.
        self.observations
            .extend(projection.observations.into_iter().filter(|observation| {
                observation
                    .source()
                    .source_sequence()
                    .is_none_or(|sequence| !excluded.contains_key(&sequence))
            }));
        Ok(())
    }

    fn finish(mut self) -> Result<AcquiredRecords, AcquisitionError> {
        self.close_run()?;
        if !self.readable
            && let Some(error) = self.unreadable
        {
            return Err(map_canonical_error(error));
        }
        if let Some(error) = self.unaccounted {
            return Err(error);
        }
        Ok(AcquiredRecords {
            observations: self.observations,
            accounting: self.accounting,
            quarantined: self.quarantined,
            bounded: self.bounded,
            injected: self.injected,
        })
    }
}

/// Every native record of a source, as its second pass maps them.
#[cfg(test)]
pub(crate) fn read_native_records<T: RecordReader>(
    source: &Source,
    mut reader: T,
) -> Result<Vec<T::Record>, SourceReadError> {
    let mut values = Vec::new();
    let bytes = each_jsonl_value(source, SourceAccess::ByName, |mut value| {
        reader.observe(&mut value);
        values.push(value);
    })?;
    for value in &values {
        reader.read(value)?;
    }
    reader.rewind(bytes)?;
    values.iter().map(|value| reader.read(value)).collect()
}
