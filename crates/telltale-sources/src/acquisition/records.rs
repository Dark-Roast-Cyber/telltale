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

use std::collections::BTreeMap;

use serde_json::Value;
use telltale_schema::observation::{
    CanonicalObservationV2, MAX_CANONICAL_RETAINED_BYTES, SourceScale,
};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

use super::sessions::{AmbiguousSessions, LatestSessions, SessionOrder, Sessions};
use super::{
    AMBIGUOUS_SESSION_IDENTITY, AccountingBuilder, AcquisitionError, BoundedUnit, CanonicalError,
    Excluded, LargeSourceBytes, NativeUnit, QuarantinedUnit, RecordProjection, SessionMetadata,
    SourceAccess, account_unit, map_canonical_error, map_source_read, unit_tool_calls,
};
use crate::source_read::{
    Cut, HeldValues, SourceReadError, each_jsonl_value, each_large_jsonl_value,
};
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

    /// Whether a large source lacks records before the one read last, by the
    /// numbers it gives them.
    fn follows_a_gap(&self) -> bool {
        false
    }

    /// Whether a large source ends before records it says it has.
    fn ends_in_a_gap(&self) -> bool {
        false
    }

    /// The bytes the second pass reads beside those of a large source.
    fn bytes_beside(&self) -> usize {
        0
    }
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

pub(crate) trait NativeRecord {
    fn facts(&self) -> RecordFacts<'_>;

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

/// Takes the observations of a source as its records are projected.
///
/// Nothing comes before the whole source was read, mapped and counted, and
/// observations come in source order. A failure after that still fails the
/// source: what was taken before it must then not be used.
pub trait ObservationSink {
    /// Comes once, before any observation: how far the source's bounds scale, and
    /// of which of its sessions it is that observations are evaluated. All are
    /// handed over, so that the others can be reported.
    fn start(&mut self, _scale: SourceScale, _latest: &LatestSessions) {}

    /// Whether the source is wanted no longer. A large one is then read no
    /// further and fails, at any time; what it fails with says nothing of it.
    fn stops(&mut self) -> bool {
        false
    }

    /// The admitted observations of one projection, never none.
    fn take(&mut self, observations: Vec<CanonicalObservationV2>);

    /// The source failed, or will: nothing taken is used any more.
    fn discard(&mut self);
}

impl ObservationSink for Vec<CanonicalObservationV2> {
    fn take(&mut self, mut observations: Vec<CanonicalObservationV2>) {
        self.append(&mut observations);
    }

    fn discard(&mut self) {
        *self = Vec::new();
    }
}

/// The admitted parts of a per-record source beside its observations.
pub(super) struct AcquiredRecords {
    pub(super) accounting: AccountingBuilder,
    pub(super) quarantined: Vec<QuarantinedUnit>,
    pub(super) bounded: Vec<BoundedUnit>,
    pub(super) missed: Missed,
}

/// What a large source is evaluated without, where a smaller one fails.
#[derive(Clone, Copy, Default)]
pub(super) struct Missed {
    /// Records, or the rest of the source after some, could not be read, mapped
    /// or accounted.
    pub(super) records: bool,
    /// The end of the source was left out, and is reported.
    pub(super) end: bool,
    /// Its last line may still be written.
    pub(super) may_come: bool,
    /// Accounting held no more activity.
    pub(super) activity: bool,
}

/// Records of a large source that could not be read or counted, by their place
/// in it. They are passed over, and the first of them listed.
#[derive(Default)]
struct PassedOver {
    /// Ascending.
    places: Vec<u32>,
    listed: Vec<QuarantinedUnit>,
    first: Option<AcquisitionError>,
}

/// Records of a large source that are listed as passed over.
const MAX_LISTED_RECORDS: usize = 65_536;
/// Codes of what [`super::acquire_large_source`] passes over.
const UNREADABLE_RECORD: &str = "unreadable_record";
/// Records before this one are not in the source: it numbers its records, and the
/// number of this one is not the next.
pub(super) const MISSING_RECORDS: &str = "missing_records";
pub(super) const SOURCE_CEILING: &str = "source_ceiling_exceeded";
pub(super) const READ_INTERRUPTED: &str = "source_read_interrupted";
pub(super) const UNFINISHED_RECORD: &str = "source_ends_unfinished";
/// What a source fails with that its sink stopped.
const STOPPED: AcquisitionError = AcquisitionError::SourceRead;
/// How long after a source last changed its last line may still be written.
const WRITING: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Whether nothing wrote to the source for so long that nothing will. A time that
/// is still to come tells nothing, and could keep its end unreported for ever.
fn is_settled(source: &Source) -> bool {
    let changed = std::fs::metadata(&source.path).and_then(|file| file.modified());
    changed.is_ok_and(|changed| changed.elapsed().map_or(true, |age| age > WRITING))
}

impl PassedOver {
    fn add(&mut self, place: usize, code: &'static str, error: AcquisitionError) {
        self.first.get_or_insert(error);
        if let Ok(place) = u32::try_from(place) {
            self.places.push(place);
        }
        self.list(place, code);
    }

    fn list(&mut self, place: usize, code: &'static str) {
        if self.listed.len() < MAX_LISTED_RECORDS {
            self.listed.push(unread_unit(place, code));
        }
    }

    fn holds(&self, place: usize) -> bool {
        u32::try_from(place).is_ok_and(|place| self.places.binary_search(&place).is_ok())
    }
}

/// What of a source at `place` could not be read.
fn unread_unit(place: usize, code: &'static str) -> QuarantinedUnit {
    QuarantinedUnit {
        session_id: None,
        native_id: String::new(),
        source_sequence: place as u64,
        code,
        bound: None,
    }
}

/// Reads a JSONL source through an adapter's `reader`. `project` maps adjacent
/// records and fails if their observations hold more than the given number of
/// retained bytes.
pub(super) fn acquire_jsonl_records<T: RecordReader>(
    source: &Source,
    access: SourceAccess<'_>,
    mut reader: T,
    sink: &mut dyn ObservationSink,
    project: impl FnMut(&[T::Record], usize) -> Result<RecordProjection, CanonicalError>,
) -> Result<(AcquiredRecords, SourceScale), AcquisitionError> {
    let large = match access {
        SourceAccess::Large(bytes) => Some(bytes),
        _ => None,
    };
    let read_error = |error| map_source_read(error, access);
    let mut values = HeldValues::default();
    let (bytes, cut) = if let Some(LargeSourceBytes(most)) = large {
        let read = each_large_jsonl_value(source, most, |value| {
            let value = value.map(|mut value| {
                reader.observe(&mut value);
                value
            });
            // No reader takes this for a record, and each counts its line.
            values.push(&value.unwrap_or_default());
            !sink.stops()
        })
        .map_err(read_error)?;
        if read.cut == Some(Cut::Stopped) {
            return Err(STOPPED);
        }
        (read.bytes, read.cut)
    } else {
        let bytes = each_jsonl_value(source, access, |mut value| {
            reader.observe(&mut value);
            values.push(&value);
        })
        .map_err(read_error)?;
        (bytes, None)
    };
    let large = large.is_some();
    let new_accounting = || {
        if large {
            AccountingBuilder::of_large_source()
        } else {
            AccountingBuilder::default()
        }
    };
    let mut accounting = new_accounting();
    let mut counted = Ok(());
    let mut sessions = Sessions::default();
    let mut order = SessionOrder::default();
    let mut passed = PassedOver::default();
    let unread = reader.clone();
    let mut records = 0;
    for (place, value) in values.iter().enumerate() {
        if large && sink.stops() {
            return Err(STOPPED);
        }
        records += 1;
        let record = reader.read(&value).map_err(read_error);
        if large && reader.follows_a_gap() {
            passed.list(place, MISSING_RECORDS);
        }
        let record = match record {
            Ok(record) => record,
            Err(error) if large => {
                passed.add(place, UNREADABLE_RECORD, error);
                continue;
            }
            Err(error) => return Err(error),
        };
        // A failure to map wins, so the rest is still mapped.
        if counted.is_ok() {
            counted = count(&mut accounting, &record, &AmbiguousSessions::default());
            if let Err(error) = counted
                && large
            {
                counted = Ok(());
                passed.add(place, error.code(), error);
                continue;
            }
            if counted.is_err() {
                accounting = AccountingBuilder::default();
            }
        }
        let facts = record.facts();
        sessions.add(facts.session_id);
        if large {
            order.add(facts.session_id, facts.kind, facts.source_sequence);
        }
    }
    let ambiguous = sessions.ambiguous();
    if !ambiguous.is_empty() {
        // Rare, and known only now: what was counted took each of these
        // sessions for the one its ID is reported as.
        accounting = new_accounting();
        order = SessionOrder::default();
        counted = Ok(());
        let mut reader = unread;
        for (place, value) in values.iter().enumerate() {
            let record = reader.read(&value).map_err(read_error);
            if passed.holds(place) {
                continue;
            }
            let record = record?;
            counted = count(&mut accounting, &record, &ambiguous);
            if counted.is_err() {
                break;
            }
            let facts = record.facts();
            if large && facts.session_id.is_none_or(|id| !ambiguous.contains(id)) {
                order.add(facts.session_id, facts.kind, facts.source_sequence);
            }
        }
    }
    // The end of one that is cut off is missing anyway.
    if large && cut.is_none() && reader.ends_in_a_gap() {
        passed.list(records, MISSING_RECORDS);
    }
    reader.rewind(bytes).map_err(read_error)?;
    counted?;
    if let Some(error) = passed.first
        && passed.places.len() == records
    {
        return Err(error);
    }
    let end = match cut {
        Some(Cut::Ceiling) => Some(SOURCE_CEILING),
        Some(Cut::Interrupted) => Some(READ_INTERRUPTED),
        Some(Cut::Unfinished) => is_settled(source).then_some(UNFINISHED_RECORD),
        Some(Cut::Stopped) | None => None,
    };
    let scale = SourceScale::for_source_bytes(bytes + reader.bytes_beside());
    let limit = scale.apply(MAX_CANONICAL_RETAINED_BYTES);
    let latest = order.latest();
    sink.start(scale, &latest);
    let mut run = RecordRun::new(accounting, ambiguous, limit, sink, project);
    run.large = large;
    run.latest = latest;
    run.missed = Missed {
        records: !passed.listed.is_empty() || cut == Some(Cut::Interrupted),
        end: end.is_some(),
        may_come: cut == Some(Cut::Unfinished) && end.is_none(),
        activity: false,
    };
    run.quarantined = std::mem::take(&mut passed.listed);
    for (place, value) in values.into_values().enumerate() {
        let record = reader.read(&value).map_err(read_error);
        // Its record holds what is projected of it.
        drop(value);
        if passed.holds(place) {
            continue;
        }
        if large && run.sink.stops() {
            return Err(STOPPED);
        }
        run.record(record?)?;
    }
    let mut acquired = run.finish()?;
    // Listed however many units come before it.
    let end = end.map(|code| unread_unit(records, code));
    acquired.quarantined.extend(end);
    Ok((acquired, scale))
}

/// Counts, projects and accounts native records that are already in memory,
/// given in source order, with at most `limit` retained bytes.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(super) fn acquire_native_records<R: NativeRecord>(
    records: Vec<R>,
    limit: usize,
    sink: &mut dyn ObservationSink,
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
    let mut run = RecordRun::new(accounting, ambiguous, limit, sink, project);
    for record in records {
        run.record(record)?;
    }
    run.finish()
}

/// Counts a record, outside session scope if its session is `ambiguous`.
fn count(
    accounting: &mut AccountingBuilder,
    record: &impl NativeRecord,
    ambiguous: &AmbiguousSessions,
) -> Result<(), AcquisitionError> {
    let facts = record.facts();
    accounting.record(
        facts.session_id.filter(|id| !ambiguous.contains(id)),
        facts.attestation,
        &[facts.kind],
        unit_tool_calls(facts.kind, &facts.tool_names),
    )
}

/// Projects and accounts counted records given in source order.
struct RecordRun<'s, R, P> {
    project: P,
    accounting: AccountingBuilder,
    ambiguous: AmbiguousSessions,
    /// The retained bytes that observations may still take.
    remaining: usize,
    sink: &'s mut dyn ObservationSink,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    /// The open run of adjacent records that are projected together.
    run: Vec<R>,
    /// Whether nobody holds the observations, and a record that fails is passed
    /// over instead of failing the source.
    large: bool,
    /// The sessions of a large source that are evaluated.
    latest: LatestSessions,
    missed: Missed,
    /// The first failure to account a projected record. The records after it
    /// are still projected, because a failure to project wins over it.
    unaccounted: Option<AcquisitionError>,
}

impl<'s, R, P> RecordRun<'s, R, P>
where
    R: NativeRecord,
    P: FnMut(&[R], usize) -> Result<RecordProjection, CanonicalError>,
{
    fn new(
        accounting: AccountingBuilder,
        ambiguous: AmbiguousSessions,
        limit: usize,
        sink: &'s mut dyn ObservationSink,
        project: P,
    ) -> Self {
        Self {
            project,
            accounting,
            ambiguous,
            remaining: limit,
            sink,
            quarantined: Vec::new(),
            bounded: Vec::new(),
            run: Vec::new(),
            large: false,
            latest: LatestSessions::default(),
            missed: Missed::default(),
            unaccounted: None,
        }
    }

    fn record(&mut self, record: R) -> Result<(), AcquisitionError> {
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
        let projection = match (self.project)(records, self.remaining).map_err(map_canonical_error)
        {
            Ok(projection) => projection,
            Err(error) if self.large => {
                self.pass_over(records, error);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let retained = projection
            .observations
            .iter()
            .map(CanonicalObservationV2::retained_byte_len)
            .sum::<usize>();
        // Projection holds its observations to the limit it is given.
        if !self.large {
            self.remaining = self.remaining.saturating_sub(retained);
        }
        if self.unaccounted.is_none()
            && let Err(error) = self.account(records, projection)
        {
            self.unaccounted = Some(error);
            self.sink.discard();
            self.quarantined = Vec::new();
            self.bounded = Vec::new();
        }
        Ok(())
    }

    /// Lists the records of a projection that failed.
    fn pass_over(&mut self, records: &[R], error: AcquisitionError) {
        self.missed.records = true;
        let room = MAX_LISTED_RECORDS.saturating_sub(self.quarantined.len());
        let units = records.iter().take(room).map(|record| {
            let facts = record.facts();
            QuarantinedUnit {
                session_id: facts.session_id.map(str::to_owned),
                native_id: record.native_id(),
                source_sequence: facts.source_sequence,
                code: error.code(),
                bound: error.bound_context(),
            }
        });
        self.quarantined.extend(units);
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
            if self.large
                && let (Some(id), Ok(metadata)) = (facts.session_id, facts.attestation)
            {
                let latest = &self.latest;
                self.accounting.describe(id, metadata, || latest.names(id));
            }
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
            let accounted = account_unit(
                &mut self.accounting,
                &mut excluded,
                &mut self.quarantined,
                unit,
            );
            let accounted = match accounted {
                Err(AcquisitionError::ContributionCapacity) if self.large => {
                    // The record is valid, only what it adds to activity is not
                    // held. It is evaluated all the same.
                    self.missed.activity = true;
                    true
                }
                accounted => accounted?,
            };
            if accounted {
                self.bounded
                    .extend(replaced.into_iter().flatten().map(|replaced| {
                        let (session_id, native_id) =
                            record.bounded_coordinates(&projection.observations);
                        BoundedUnit::new(session_id, native_id, replaced.clone())
                    }));
            }
        }
        if self.large {
            self.quarantined.truncate(MAX_LISTED_RECORDS);
            self.bounded.truncate(MAX_LISTED_RECORDS);
        }
        // A record that accounting refused leaves its observations out, but
        // they were part of the retained budget.
        let mut observations = projection.observations;
        observations.retain(|observation| {
            observation
                .source()
                .source_sequence()
                .is_none_or(|sequence| !excluded.contains_key(&sequence))
        });
        if !observations.is_empty() {
            self.sink.take(observations);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<AcquiredRecords, AcquisitionError> {
        self.close_run()?;
        if let Some(error) = self.unaccounted {
            return Err(error);
        }
        Ok(AcquiredRecords {
            accounting: self.accounting,
            quarantined: self.quarantined,
            bounded: self.bounded,
            missed: self.missed,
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
