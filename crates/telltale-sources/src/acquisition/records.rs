//! Acquires a per-record source while it is read: each value becomes a native
//! record that is counted, projected and accounted, and then released.
//!
//! The outcome is that of whole passes over the source: read it, map it to
//! native records, count them, project them, account them. A failure of an
//! earlier pass wins over any failure of a later one, wherever in the source
//! each is, and a failed source yields nothing. So a failure ends its own pass
//! and the later ones, while the earlier passes read on.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use telltale_schema::observation::{
    CanonicalObservationV2, MAX_CANONICAL_RETAINED_BYTES, ObservationError, SourceScale,
    ValidationCode,
};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

use super::{
    AccountingBuilder, AcquisitionError, BoundedUnit, CanonicalError, Excluded, NativeUnit,
    QuarantinedUnit, RecordProjection, SessionMetadata, SourceAccess, account_unit,
    map_canonical_error, map_observation_error, map_source_read, unit_tool_calls,
};
use crate::source_read::{JsonlInput, SourceReadError};
use crate::sources::claude::native::ClaudeNativeRecord;
use crate::sources::codex::native::CodexNativeRecord;
use crate::sources::envelope::native::EnvelopeRecord;
use crate::sources::pi::native::PiNativeRecord;

/// One adapter's reading of a JSONL source, a value at a time. What it keeps
/// between values is all that later records need of earlier ones.
pub(crate) trait RecordReader {
    type Record: NativeRecord;

    /// Reads the next value and adds the records that are now complete, in
    /// source order.
    fn read(
        &mut self,
        value: Value,
        records: &mut Vec<Self::Record>,
    ) -> Result<(), SourceReadError>;

    /// Adds the records that waited for the end of the source, and makes the
    /// checks only the whole source allows.
    fn finish(&mut self, _records: &mut Vec<Self::Record>) -> Result<(), SourceReadError> {
        Ok(())
    }

    /// Decides what the whole source says about a record that is settled at
    /// its end ([`Settlement::AtEnd`]).
    fn settle(&self, _record: &mut Self::Record) {}

    /// Whether the source names one owner, for a source whose records all
    /// belong to the session it names.
    fn ownership(&self) -> Result<(), AcquisitionError> {
        Ok(())
    }
}

/// When a record can be projected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settlement {
    /// By itself, as soon as it is read.
    Alone,
    /// Together with the adjacent records that are not settled alone.
    WithRun,
    /// As [`Self::WithRun`], after the whole source was read.
    AtEnd,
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
}

pub(crate) trait NativeRecord: Clone {
    fn facts(&self) -> RecordFacts<'_>;

    /// The record's own coordinate, built only to report the record.
    fn native_id(&self) -> String;

    fn settlement(&self) -> Settlement {
        Settlement::Alone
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
        }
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
        }
    }

    fn native_id(&self) -> String {
        self.quarantine_native_id()
    }

    fn settlement(&self) -> Settlement {
        CodexNativeRecord::settlement(self)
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
        }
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
        }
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
}

/// Reads a JSONL source through an adapter's `reader`, which is given the
/// source's length. `project` maps adjacent records and fails if their
/// observations hold more than the given number of retained bytes.
pub(super) fn acquire_jsonl_records<T: RecordReader>(
    source: &Source,
    access: SourceAccess<'_>,
    reader: impl FnOnce(usize) -> T,
    project: impl FnMut(&[T::Record], usize) -> Result<RecordProjection, CanonicalError>,
) -> Result<(AcquiredRecords, SourceScale), AcquisitionError> {
    let read_error = |error| map_source_read(error, access);
    let input = JsonlInput::open(source, access).map_err(read_error)?;
    let mut reader = reader(input.len());
    let mut run = RecordRun::new(project);
    let mut unmapped = None;
    let mut records = Vec::new();
    let bytes = input
        .each(|value| {
            if unmapped.is_some() {
                return;
            }
            match reader.read(value, &mut records) {
                Ok(()) => records.drain(..).for_each(|record| run.record(record)),
                Err(error) => {
                    unmapped = Some(error);
                    run.release();
                }
            }
        })
        .map_err(read_error)?;
    if let Some(error) = unmapped {
        return Err(read_error(error));
    }
    reader.finish(&mut records).map_err(read_error)?;
    records.drain(..).for_each(|record| run.record(record));
    run.close_run();
    for record in run.held.iter_mut().flatten() {
        reader.settle(record);
    }
    reader.ownership()?;
    let scale = SourceScale::for_source_bytes(bytes);
    let acquired = run.finish(scale.apply(MAX_CANONICAL_RETAINED_BYTES))?;
    Ok((acquired, scale))
}

/// Counts, projects and accounts native records given in source order.
pub(super) struct RecordRun<R, P> {
    project: P,
    accounting: AccountingBuilder,
    observations: Vec<CanonicalObservationV2>,
    /// Retained bytes of `observations`.
    retained: usize,
    /// Records whose observations are left out, because accounting refused
    /// them. They hold their share of the retained budget until the end.
    excluded: BTreeSet<u64>,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    /// The open run of adjacent records that are not settled alone, and
    /// whether one of them waits for the end of the source.
    run: Vec<R>,
    run_waits: bool,
    held: Vec<Vec<R>>,
    /// The first failure to count a record.
    uncounted: Option<AcquisitionError>,
    /// The first records that projection failed on.
    unprojected: Option<Vec<R>>,
    /// The first failure to account a projected record.
    unaccounted: Option<AcquisitionError>,
}

impl<R, P> RecordRun<R, P>
where
    R: NativeRecord,
    P: FnMut(&[R], usize) -> Result<RecordProjection, CanonicalError>,
{
    pub(super) fn new(project: P) -> Self {
        Self {
            project,
            accounting: AccountingBuilder::default(),
            observations: Vec::new(),
            retained: 0,
            excluded: BTreeSet::new(),
            quarantined: Vec::new(),
            bounded: Vec::new(),
            run: Vec::new(),
            run_waits: false,
            held: Vec::new(),
            uncounted: None,
            unprojected: None,
            unaccounted: None,
        }
    }

    pub(super) fn record(&mut self, record: R) {
        if self.uncounted.is_some() {
            return;
        }
        let facts = record.facts();
        if let Err(error) = self.accounting.record(
            facts.session_id,
            facts.attestation,
            &[facts.kind],
            unit_tool_calls(facts.kind, &facts.tool_names),
        ) {
            self.uncounted = Some(error);
            self.release();
            return;
        }
        drop(facts);
        match record.settlement() {
            Settlement::Alone => {
                self.close_run();
                self.project_records(std::slice::from_ref(&record));
            }
            settlement if self.unprojected.is_none() => {
                self.run_waits |= settlement == Settlement::AtEnd;
                self.run.push(record);
            }
            _ => {}
        }
    }

    /// Drops what only a source without this failure would use.
    fn release(&mut self) {
        self.observations = Vec::new();
        self.run = Vec::new();
        self.held = Vec::new();
    }

    fn close_run(&mut self) {
        let run = std::mem::take(&mut self.run);
        if std::mem::take(&mut self.run_waits) {
            self.held.push(run);
        } else if !run.is_empty() {
            self.project_records(&run);
        }
    }

    fn project_records(&mut self, records: &[R]) {
        if self.unprojected.is_some() {
            return;
        }
        // The budget scales with the bytes read, which only the end tells.
        // Until then the largest one holds.
        let largest = SourceScale::for_source_bytes(usize::MAX).apply(MAX_CANONICAL_RETAINED_BYTES);
        match (self.project)(records, largest.saturating_sub(self.retained)) {
            Ok(projection) => {
                self.retained = self
                    .retained
                    .saturating_add(retained_bytes(&projection.observations));
                self.account(records, projection);
            }
            Err(_) => self.unprojected = Some(records.to_vec()),
        }
    }

    fn account(&mut self, records: &[R], projection: RecordProjection) {
        let mut excluded = projection
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, (unit.code, unit.bound)))
            .collect::<Excluded>();
        let mut replaced = BTreeMap::<_, Vec<_>>::new();
        for unit in projection.bounded {
            replaced.entry(unit.source_sequence).or_default().push(unit);
        }
        for record in records {
            if self.unaccounted.is_some() {
                break;
            }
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
            let projected = !excluded.contains_key(&facts.source_sequence);
            match account_unit(
                &mut self.accounting,
                &mut excluded,
                &mut self.quarantined,
                unit,
            ) {
                Ok(true) => self
                    .bounded
                    .extend(replaced.into_iter().flatten().map(|replaced| {
                        let (session_id, native_id) =
                            record.bounded_coordinates(&projection.observations);
                        BoundedUnit::new(session_id, native_id, replaced.clone())
                    })),
                Ok(false) if projected => {
                    self.excluded.insert(facts.source_sequence);
                }
                Ok(false) => {}
                Err(error) => self.unaccounted = Some(error),
            }
        }
        self.observations.extend(projection.observations);
    }

    /// Settles the records that waited, holds the source to `limit` retained
    /// bytes, and reports the first failure of the earliest pass that failed.
    pub(super) fn finish(mut self, limit: usize) -> Result<AcquiredRecords, AcquisitionError> {
        self.close_run();
        if let Some(error) = self.uncounted {
            return Err(error);
        }
        let unbounded = || {
            map_observation_error(ObservationError::from_validation_code(
                ValidationCode::UnboundedValue,
            ))
        };
        let within = |retained: usize| {
            if retained > limit {
                Err(unbounded())
            } else {
                Ok(retained)
            }
        };
        // Projection fails where the source's own order reaches the failure,
        // so held records are projected against what precedes them.
        let held = std::mem::take(&mut self.held);
        let settled_late = !held.is_empty();
        let mut projected = std::mem::take(&mut self.observations);
        let mut preceding = projected.iter().peekable();
        let mut preceding_bytes = 0;
        let mut late_bytes = 0;
        for records in held {
            let first = records.first().map(|record| record.facts().source_sequence);
            while let Some(observation) =
                preceding.next_if(|observation| observation.source().source_sequence() < first)
            {
                preceding_bytes += observation.retained_byte_len();
            }
            let retained = within(preceding_bytes + late_bytes)?;
            let projection =
                (self.project)(&records, limit - retained).map_err(map_canonical_error)?;
            late_bytes += retained_bytes(&projection.observations);
            self.account(&records, projection);
        }
        let retained = within(self.retained + late_bytes)?;
        if let Some(records) = &self.unprojected {
            // Projection fails again within this smaller budget, and reports
            // what comes first: the budget or the records' own failure.
            return Err((self.project)(records, limit - retained)
                .err()
                .map_or_else(unbounded, map_canonical_error));
        }
        if let Some(error) = self.unaccounted {
            return Err(error);
        }
        projected.append(&mut self.observations);
        self.observations = projected;
        if settled_late {
            self.observations
                .sort_by_key(|observation| observation.source().source_sequence());
            self.quarantined.sort_by_key(|unit| unit.source_sequence);
            self.bounded.sort_by_key(|unit| unit.source_sequence);
        }
        if !self.excluded.is_empty() {
            self.observations.retain(|observation| {
                observation
                    .source()
                    .source_sequence()
                    .is_none_or(|sequence| !self.excluded.contains(&sequence))
            });
        }
        Ok(AcquiredRecords {
            observations: self.observations,
            accounting: self.accounting,
            quarantined: self.quarantined,
            bounded: self.bounded,
        })
    }
}

fn retained_bytes(observations: &[CanonicalObservationV2]) -> usize {
    observations
        .iter()
        .map(CanonicalObservationV2::retained_byte_len)
        .fold(0, usize::saturating_add)
}

/// Every native record of a source, as acquisition settles them.
#[cfg(test)]
pub(crate) fn read_native_records<T: RecordReader>(
    source: &Source,
    reader: impl FnOnce(usize) -> T,
) -> Result<Vec<T::Record>, SourceReadError> {
    let input = JsonlInput::open(source, SourceAccess::ByName)?;
    let mut reader = reader(input.len());
    let mut records = Vec::new();
    let mut failure = None;
    input.each(|value| {
        if failure.is_none() {
            failure = reader.read(value, &mut records).err();
        }
    })?;
    failure.map_or(Ok(()), Err)?;
    reader.finish(&mut records)?;
    for record in &mut records {
        reader.settle(record);
    }
    Ok(records)
}
