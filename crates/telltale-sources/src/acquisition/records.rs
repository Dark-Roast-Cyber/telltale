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
//! A source whose observations may be over its retained budget is measured
//! first: its records are projected and dropped, one after another, with less
//! of their calls' values each time, until the rest fits.
//!
//! What a record names outside its source, such as a spilled tool result, is
//! read when the record is mapped again: after the source is closed, in source
//! order, and between projections rather than all before the first one.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;
use telltale_schema::observation::{
    CanonicalObservationV2, MAX_CANONICAL_RETAINED_BYTES, SourceScale,
};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

use super::containment::{
    CONFLICTING_SESSION_IDS, MISSING_RECORDS, UNBOUNDED_VALUE, UNUSABLE_RECORD_ID, add_code,
    reported_code,
};
use super::sessions::{AmbiguousSessions, LatestSessions, SessionOrder, Sessions};
use super::transcript::{InjectedText, InjectedTexts};
use super::{
    AMBIGUOUS_SESSION_IDENTITY, AccountingBuilder, AcquisitionError, BoundedUnit, CanonicalError,
    DAMAGED_NOT_NAMED, Excluded, NativeUnit, QuarantinedRecord, QuarantinedUnit, RECORDS_NOT_NAMED,
    RecordProjection, Room, SessionMetadata, SourceAccess, SourceRoom, UNREAD_NOT_NAMED,
    account_unit, fair_share, map_canonical_error, map_source_read, retained_bytes,
    unit_tool_calls,
};
use crate::source_read::{Cut, HeldValues, SourceReadError, each_jsonl_value, limit_error};
use crate::sources::antigravity::native::AntigravityRecord;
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

    /// Whether every line has to decode, as in a hook journal.
    fn is_strict(&self) -> bool {
        false
    }

    fn read(&mut self, value: &Value) -> Result<Self::Record, SourceReadError>;

    /// Ends the first pass over a source of `bytes` bytes with the checks only
    /// the whole source allows, and prepares the second. `true` if that one
    /// counts a record otherwise.
    fn rewind(&mut self, bytes: usize) -> Result<bool, SourceReadError>;

    /// The bytes as JSON, at most, that a record of `value` holds from outside
    /// of it.
    fn outside(&self, _value: &Value) -> usize {
        0
    }

    /// Told by the first pass: the most records before or after one that it can
    /// decide together with.
    fn most_together(&self) -> usize {
        0
    }

    /// Whether the source lacks records before the one read last, by the
    /// numbers it gives them. That is listed beside whatever is wrong with it.
    fn follows_a_gap(&self) -> bool {
        false
    }

    /// Whether the source ends before records it says it has.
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
    /// The record requests a tool and holds the call's result as well.
    returned: bool,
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

    /// Where the record stands among the others, which its observations report
    /// as their sequence.
    fn place(&self) -> u64 {
        self.facts().source_sequence
    }

    /// Leaves out the id its harness gave the record and its observations are
    /// known by, because another record has it too. Tells whether it had one.
    fn forget_id(&mut self) -> bool {
        false
    }

    /// Whether another record has the id it is known by and keeps it, though it
    /// may come after this one.
    fn repeats_id(&self) -> bool {
        false
    }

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

    /// How adjacent records of a run are handed over in parts, which gives what the
    /// whole run gives: the length of each. Those after them stay, unless the run has
    /// `ended`, because the next records can decide with them.
    fn run_parts(run: &[Self], ended: bool, _most_together: usize) -> Vec<usize>
    where
        Self: Sized,
    {
        Vec::from_iter(ended.then_some(run.len()))
    }

    /// The bytes of text the record holds in a run.
    fn text_bytes(&self) -> usize {
        0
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
            returned: false,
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

    /// Only a line of a hook journal has one. It loses nothing without it.
    fn forget_id(&mut self) -> bool {
        self.journal_id.take().is_some()
    }
}

impl NativeRecord for CodexNativeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.effective_session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            returned: self.tool.requested_by_item && !self.tool.counted_with_call,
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

    fn place(&self) -> u64 {
        self.place
    }

    fn forget_id(&mut self) -> bool {
        let forgotten = self.completed.take().is_some();
        if forgotten {
            add_code(&mut self.contained, UNUSABLE_RECORD_ID);
        }
        forgotten
    }

    fn joins_run(&self) -> bool {
        CodexNativeRecord::joins_run(self)
    }

    fn parts_from(&self, next: &Self) -> bool {
        CodexNativeRecord::parts_from(self, next)
    }

    fn run_parts(run: &[Self], ended: bool, most_together: usize) -> Vec<usize> {
        CodexNativeRecord::run_parts(run, ended, most_together)
    }

    fn text_bytes(&self) -> usize {
        CodexNativeRecord::text_bytes(self)
    }
}

impl NativeRecord for PiNativeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            returned: false,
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

    fn repeats_id(&self) -> bool {
        self.repeats_id
    }

    fn forget_id(&mut self) -> bool {
        let forgotten = self.native_id.take().is_some();
        if forgotten {
            add_code(&mut self.contained, UNUSABLE_RECORD_ID);
        }
        forgotten
    }
}

impl NativeRecord for AntigravityRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            returned: false,
            tool_names: self.accounting_tool_names(),
            timestamp: self.timestamp.as_deref(),
            texts: &self.contribution_strings,
            contained: self.contained,
        }
    }

    fn injected(&self) -> Option<InjectedText> {
        self.injected
    }

    fn native_id(&self) -> String {
        self.native_id.clone().unwrap_or_default()
    }

    fn forget_id(&mut self) -> bool {
        let forgotten = self.native_id.take().is_some();
        if forgotten {
            add_code(&mut self.contained, UNUSABLE_RECORD_ID);
        }
        forgotten
    }
}

impl NativeRecord for EnvelopeRecord {
    fn facts(&self) -> RecordFacts<'_> {
        RecordFacts {
            session_id: self.session_id.as_deref(),
            attestation: &self.attestation,
            source_sequence: self.source_sequence,
            kind: self.accounting_kind(),
            returned: false,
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

    fn forget_id(&mut self) -> bool {
        let forgotten = self.native_id.take().is_some();
        if forgotten {
            add_code(&mut self.contained, UNUSABLE_RECORD_ID);
        }
        forgotten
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

    /// Whether there is still room for long text of tools that no table lists.
    /// Without it such a call has its text replaced, and is listed as bounded.
    fn holds_unlisted_text(&mut self) -> bool {
        true
    }

    /// The admitted observations of one projection, never none.
    fn take(&mut self, observations: Vec<CanonicalObservationV2>);

    /// The source failed, or will: nothing taken is used any more. Comes once for
    /// every failure after [`Self::start`], also where the sink stopped the source, and
    /// for no other.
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
    /// The units with replaced values that `bounded` does not hold.
    pub(super) unlisted_bounded: usize,
    /// Of every record of a source that is held whole, also one that is
    /// quarantined.
    pub(super) injected: InjectedTexts,
    /// Why the source was not read to its end.
    pub(super) cut: Option<Cut>,
}

/// How a JSONL source is read.
#[derive(Clone, Copy)]
pub(super) struct SourceReading<'a> {
    pub(super) access: SourceAccess<'a>,
    /// Makes what counts the records.
    pub(super) new_accounting: fn() -> AccountingBuilder,
    /// What a record has room for at first.
    pub(super) room: Room,
    /// Whether every value is kept, so that a source over its budget fails.
    pub(super) strict: bool,
}

/// What a large source holds of adjacent records that may decide together. Tests lower
/// the bounds.
#[derive(Clone, Copy)]
pub(crate) struct RunBounds {
    /// The bytes that records may take before they are looked at, and handed over as
    /// far as they are decided.
    pub(crate) open: usize,
    /// The records, and the bytes of their text, that are handed over at once.
    pub(crate) records: usize,
    pub(crate) text: usize,
}

const PRODUCTION_RUN: RunBounds = RunBounds {
    open: 8 * 1024 * 1024,
    records: 1_024,
    text: 1024 * 1024,
};
/// About what a record of a run takes beside its text.
const RUN_RECORD_BYTES: usize = 1_024;

#[cfg(not(test))]
pub(crate) const fn run_bounds() -> RunBounds {
    PRODUCTION_RUN
}

#[cfg(test)]
thread_local! {
    pub(crate) static RUN_BOUNDS: std::cell::Cell<RunBounds> =
        const { std::cell::Cell::new(PRODUCTION_RUN) };
}

#[cfg(test)]
pub(crate) fn run_bounds() -> RunBounds {
    RUN_BOUNDS.get()
}

/// Records of a large source that are listed for one reason. A source held whole
/// has no more than a few times as many.
const MAX_LISTED_RECORDS: usize = 65_536;
/// Sessions of damaged records that are listed however many records are.
const MAX_LISTED_SESSIONS: usize = 4_096;
pub(super) const SOURCE_CEILING: &str = "source_ceiling_exceeded";
pub(super) const READ_INTERRUPTED: &str = "source_read_interrupted";
/// What a source fails with that its sink stopped.
const STOPPED: AcquisitionError = AcquisitionError::SourceRead;

/// Holds what a large source lists to a bound. What is over it is counted, but the
/// first record of a kind or of a session is always listed.
#[derive(Default)]
struct Listing {
    /// How many units were looked at and are listed.
    listed: usize,
    codes: BTreeSet<&'static str>,
    sessions: HashSet<String>,
    unlisted: BTreeMap<&'static str, u64>,
    unlisted_bounded: usize,
}

impl Listing {
    /// Looks at the units that came to `units` since the last time.
    fn limit(&mut self, units: &mut Vec<QuarantinedUnit>) {
        for unit in units.split_off(self.listed) {
            let is_first = self.codes.insert(unit.code)
                | (unit.is_damage()
                    && self.sessions.len() < MAX_LISTED_SESSIONS
                    && unit.session_id.as_ref().is_some_and(|id| {
                        !self.sessions.contains(id) && self.sessions.insert(id.clone())
                    }));
            if is_first || units.len() < MAX_LISTED_RECORDS {
                units.push(unit);
                continue;
            }
            let code = if unit.is_unread() {
                UNREAD_NOT_NAMED
            } else if unit.is_damage() {
                DAMAGED_NOT_NAMED
            } else {
                RECORDS_NOT_NAMED
            };
            *self.unlisted.entry(code).or_default() += 1;
        }
        self.listed = units.len();
    }
}

/// A unit that is none of the source's records, by the number that goes with it.
fn unnamed_unit(source_sequence: u64, code: &'static str) -> QuarantinedUnit {
    QuarantinedUnit {
        session_id: None,
        native_id: String::new(),
        source_sequence,
        code,
        bound: None,
    }
}

/// Reads a JSONL source through an adapter's `reader`. `project` maps adjacent
/// records within the retained bytes it is given.
pub(super) fn acquire_jsonl_records<T: RecordReader>(
    source: &Source,
    reading: SourceReading<'_>,
    mut reader: T,
    sink: &mut dyn ObservationSink,
    mut project: impl FnMut(&[T::Record], SourceRoom) -> Result<RecordProjection, CanonicalError>,
) -> Result<(AcquiredRecords, SourceScale), AcquisitionError> {
    let SourceReading {
        access,
        new_accounting,
        mut room,
        strict,
    } = reading;
    let large = matches!(access, SourceAccess::Large(_));
    let read_error = |error| map_source_read(error, access);
    let read = read_values(source, access, &mut reader, || !sink.stops()).map_err(read_error)?;
    if read.cut == Some(Cut::Stopped) {
        return Err(STOPPED);
    }
    let values = read.values;
    let mut accounting = new_accounting();
    let mut counted = Ok(());
    let mut sessions = Sessions::default();
    let mut order = SessionOrder::default();
    let mut retained = RetainedBound::default();
    for value in values.iter() {
        if sink.stops() {
            return Err(STOPPED);
        }
        if !large {
            retained.add(&value, reader.outside(&value));
        }
        let record = reader.read(&value).map_err(read_error)?;
        // A failure to map wins, so the rest is still mapped.
        if counted.is_ok() {
            counted = count(
                &mut accounting,
                &record,
                &AmbiguousSessions::default(),
                strict,
            );
            if counted.is_err() {
                accounting = new_accounting();
            }
        }
        let facts = record.facts();
        sessions.add(facts.session_id);
        if large && facts.attestation.is_ok() {
            order.add(facts.session_id, facts.kind, record.place());
        }
    }
    let ambiguous = sessions.ambiguous();
    let recount = reader.rewind(read.bytes).map_err(read_error)?;
    if recount || !ambiguous.is_empty() {
        // Rare, and known only now: what was counted took a session for the one
        // its ID is reported as, or a record for another kind than it is.
        accounting = new_accounting();
        order = SessionOrder::default();
        counted = Ok(());
        let mut reader = reader.clone();
        for value in values.iter() {
            if sink.stops() {
                return Err(STOPPED);
            }
            let record = reader.read(&value).map_err(read_error)?;
            counted = count(&mut accounting, &record, &ambiguous, strict);
            if counted.is_err() {
                break;
            }
            let facts = record.facts();
            if large
                && facts.attestation.is_ok()
                && facts.session_id.is_none_or(|id| !ambiguous.contains(id))
            {
                order.add(facts.session_id, facts.kind, record.place());
            }
        }
    }
    counted?;
    let scale = SourceScale::for_source_bytes(read.bytes + reader.bytes_beside());
    let limit = scale.apply(MAX_CANONICAL_RETAINED_BYTES);
    // Nobody holds the observations of a large source.
    if !large && !strict && retained.bytes() > limit {
        room = room_within(limit, room, &mut project, |run| {
            let mut reader = reader.clone();
            for value in values.iter() {
                run.record(reader.read(&value).map_err(read_error)?)?;
            }
            Ok(())
        })?;
    }
    let latest = order.latest();
    sink.start(scale, &latest);
    let mut run = RecordRun::new(accounting, ambiguous, limit, room, sink, project);
    if large {
        run.large = Some((latest, Listing::default()));
        run.most_together = reader.most_together();
    }
    let mut records = 0;
    for value in values.into_values() {
        let record = reader.read(&value).map_err(read_error)?;
        // Its record holds what is projected of it.
        drop(value);
        if run.sink.stops() {
            return Err(STOPPED);
        }
        if reader.follows_a_gap() {
            run.after_gap.insert(record.facts().source_sequence);
        }
        records += 1;
        run.record(record)?;
    }
    match run.finish() {
        Ok(mut acquired) => {
            // The end of one that is cut off is missing anyway.
            let end = match read.cut {
                Some(Cut::Ceiling) => Some(SOURCE_CEILING),
                Some(Cut::Interrupted) => Some(READ_INTERRUPTED),
                _ => reader.ends_in_a_gap().then_some(MISSING_RECORDS),
            };
            let end = end.map(|code| unnamed_unit(records, code));
            acquired.quarantined.extend(end);
            acquired.cut = read.cut;
            Ok((acquired, scale))
        }
        // Nothing of the source is read, so what it is not comes first.
        Err(AcquisitionError::CanonicalMapping { .. }) if read.no_objects => {
            Err(read_error(no_object(source)))
        }
        Err(error) => Err(error),
    }
}

fn no_object(source: &Source) -> SourceReadError {
    SourceReadError::SchemaDrift {
        client: source.client,
        source_id: source.source_id.clone(),
        detail: "JSONL record envelope must be an object",
    }
}

/// The lines of a source.
struct ReadValues {
    /// The value of each, null for one that does not decode, which no reader takes
    /// for a record.
    values: HeldValues,
    bytes: usize,
    cut: Option<Cut>,
    /// Whether a line is no object.
    no_objects: bool,
}

/// Reads the source as long as `goes_on`.
fn read_values(
    source: &Source,
    access: SourceAccess<'_>,
    reader: &mut impl RecordReader,
    mut goes_on: impl FnMut() -> bool,
) -> Result<ReadValues, SourceReadError> {
    let mut values = HeldValues::default();
    let (mut objects, mut others) = (false, false);
    let read = each_jsonl_value(source, access, reader.is_strict(), |value| {
        let mut value = value.unwrap_or_default();
        objects |= value.is_object();
        others |= !value.is_object();
        reader.observe(&mut value);
        values.push(&value);
        goes_on()
    })?;
    if others && !objects && read.cut != Some(Cut::Stopped) {
        // Then the source is of another form, not some of its lines damaged.
        return Err(if read.too_long {
            limit_error()
        } else {
            no_object(source)
        });
    }
    Ok(ReadValues {
        values,
        bytes: read.bytes,
        cut: read.cut,
        no_objects: others,
    })
}

/// How much of its calls' values each record keeps, from `room` down, so that
/// the records `read` hands over hold at most `limit` retained bytes together.
/// The largest records lose values first; with the least of every record a
/// source can still be over the limit.
fn room_within<R: NativeRecord, P>(
    limit: usize,
    mut room: Room,
    project: &mut P,
    read: impl Fn(&mut RecordRun<R, &mut P>) -> Result<(), AcquisitionError>,
) -> Result<Room, AcquisitionError>
where
    P: FnMut(&[R], SourceRoom) -> Result<RecordProjection, CanonicalError>,
{
    while room != Room::of(0) {
        let mut nothing = Vec::new();
        let mut run = RecordRun::new(
            AccountingBuilder::default(),
            AmbiguousSessions::default(),
            usize::MAX,
            room,
            &mut nothing,
            &mut *project,
        );
        run.sizes = Some(Vec::new());
        read(&mut run)?;
        run.close_run()?;
        let sizes = run.sizes.unwrap_or_default();
        if sizes.iter().copied().fold(0, usize::saturating_add) <= limit {
            break;
        }
        let Some(less) = room.less(fair_share(sizes, limit)) else {
            break;
        };
        room = less;
    }
    Ok(room)
}

/// Counts, projects and accounts native records that are already in memory,
/// given in source order, with at most `limit` retained bytes. `bound` is at
/// most what they retain.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(super) fn acquire_native_records<R: NativeRecord + Clone>(
    records: Vec<R>,
    limit: usize,
    bound: usize,
    mut room: Room,
    sink: &mut dyn ObservationSink,
    mut project: impl FnMut(&[R], SourceRoom) -> Result<RecordProjection, CanonicalError>,
) -> Result<AcquiredRecords, AcquisitionError> {
    let mut accounting = AccountingBuilder::default();
    let mut sessions = Sessions::default();
    for record in &records {
        sessions.add(record.facts().session_id);
    }
    let ambiguous = sessions.ambiguous();
    for record in &records {
        count(&mut accounting, record, &ambiguous, false)?;
    }
    if bound > limit {
        room = room_within(limit, room, &mut project, |run| {
            let mut records = records.iter().cloned();
            records.try_for_each(|record| run.record(record))
        })?;
    }
    let mut run = RecordRun::new(accounting, ambiguous, limit, room, sink, project);
    for record in records {
        run.record(record)?;
    }
    run.finish()
}

/// Counts a record, outside session scope if its session is `ambiguous`, or if it
/// states two and the source is not `strict`.
fn count(
    accounting: &mut AccountingBuilder,
    record: &impl NativeRecord,
    ambiguous: &AmbiguousSessions,
    strict: bool,
) -> Result<(), AcquisitionError> {
    let facts = record.facts();
    let unstated = Ok(SessionMetadata::default());
    let is_contained =
        !strict && *facts.attestation == Err(AcquisitionError::ConflictingSessionOwnership);
    accounting.record(
        facts.session_id.filter(|id| !ambiguous.contains(id)),
        if is_contained {
            &unstated
        } else {
            facts.attestation
        },
        if facts.returned {
            &[RecordKind::ToolCall, RecordKind::ToolResult]
        } else {
            std::slice::from_ref(&facts.kind)
        },
        unit_tool_calls(facts.kind, &facts.tool_names),
    )
}

/// The first half of the hash that is the id of an observation known by an id
/// of its harness. Any other is known by its place, which is its own.
fn id_hash(observation: &CanonicalObservationV2) -> Option<u128> {
    observation.source().native_id()?;
    let (_, hash) = observation.observation_id().rsplit_once(':')?;
    u128::from_str_radix(hash.get(..32)?, 16).ok()
}

/// Projects and accounts counted records given in source order.
struct RecordRun<'s, R, P> {
    project: P,
    accounting: AccountingBuilder,
    ambiguous: AmbiguousSessions,
    /// The retained bytes that observations may still take.
    remaining: usize,
    /// What each record has room for.
    room: Room,
    /// The retained bytes of each record, of a run that keeps nothing else.
    sizes: Option<Vec<usize>>,
    sink: &'s mut dyn ObservationSink,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    injected: InjectedTexts,
    /// The open run of adjacent records that are projected together.
    run: Vec<R>,
    /// See [`RecordReader::most_together`].
    most_together: usize,
    /// About the bytes that the open run may still grow by before it is handed over
    /// as far as it is decided.
    run_room: usize,
    /// Of a large source, whose observations nobody holds, the sessions that are
    /// evaluated and how much is listed.
    large: Option<(LatestSessions, Listing)>,
    /// The first failure to tell whose a record is.
    unowned: Option<AcquisitionError>,
    /// The first failure to account a projected record. The records after it
    /// are still projected, because a failure to project wins over it.
    unaccounted: Option<AcquisitionError>,
    /// See [`RecordProjection::contained`].
    unreadable: Option<CanonicalError>,
    /// Whether a record gave an observation.
    readable: bool,
    /// The ids of the observations so far, see [`id_hash`].
    ids: HashSet<u128>,
    /// The open run's records before which others are missing, by position.
    after_gap: BTreeSet<u64>,
}

impl<'s, R, P> RecordRun<'s, R, P>
where
    R: NativeRecord,
    P: FnMut(&[R], SourceRoom) -> Result<RecordProjection, CanonicalError>,
{
    fn new(
        accounting: AccountingBuilder,
        ambiguous: AmbiguousSessions,
        limit: usize,
        room: Room,
        sink: &'s mut dyn ObservationSink,
        project: P,
    ) -> Self {
        Self {
            project,
            accounting,
            ambiguous,
            remaining: limit,
            room,
            sizes: None,
            sink,
            quarantined: Vec::new(),
            bounded: Vec::new(),
            injected: InjectedTexts::new(),
            run: Vec::new(),
            most_together: 0,
            run_room: run_bounds().open,
            large: None,
            unowned: None,
            unaccounted: None,
            unreadable: None,
            readable: false,
            ids: HashSet::new(),
            after_gap: BTreeSet::new(),
        }
    }

    fn record(&mut self, record: R) -> Result<(), AcquisitionError> {
        if let Some(label) = record.injected().filter(|_| self.large.is_none()) {
            let sequence = record.facts().source_sequence;
            self.injected.insert(sequence, label);
        }
        let unowned = record.facts().attestation.as_ref().err().copied();
        if let Some(error) = unowned {
            self.close_run()?;
            self.leave_out(record, error);
            return Ok(());
        }
        if record.joins_run() {
            if self.run.last().is_some_and(|last| last.parts_from(&record)) {
                self.close_run()?;
            }
            let bytes = RUN_RECORD_BYTES + record.text_bytes();
            self.run.push(record);
            // Nobody holds the observations of a large source, so no run is held whole
            // for them either.
            if self.large.is_some() {
                self.run_room = self.run_room.saturating_sub(bytes);
                if self.run_room == 0 {
                    self.hand_over_run(false)?;
                }
            }
            return Ok(());
        }
        self.close_run()?;
        self.project_records(vec![record])
    }

    /// Projects the open run of a large source in parts, up to its end or as far as
    /// the records that follow decide nothing.
    fn hand_over_run(&mut self, ended: bool) -> Result<(), AcquisitionError> {
        let run = std::mem::take(&mut self.run);
        let parts = R::run_parts(&run, ended, self.most_together);
        let mut records = run.into_iter();
        for (index, length) in parts.into_iter().enumerate() {
            if index > 0 && self.sink.stops() {
                return Err(STOPPED);
            }
            let part = records.by_ref().take(length).collect();
            self.project_records(part)?;
        }
        self.run.extend(records);
        // What stays is looked at again, so the more it is the later.
        let held = self
            .run
            .iter()
            .map(|record| RUN_RECORD_BYTES + record.text_bytes());
        self.run_room = run_bounds().open.max(held.sum::<usize>() / 4);
        Ok(())
    }

    fn close_run(&mut self) -> Result<(), AcquisitionError> {
        if self.large.is_some() && !self.run.is_empty() {
            return self.hand_over_run(true);
        }
        let run = std::mem::take(&mut self.run);
        if run.is_empty() {
            return Ok(());
        }
        self.project_records(run)
    }

    /// Lists a record that states two sessions, and evaluates it under neither.
    fn leave_out(&mut self, record: R, error: AcquisitionError) {
        self.unowned.get_or_insert(error);
        if self.sizes.is_some() {
            return;
        }
        let left_out = QuarantinedRecord {
            source_sequence: record.facts().source_sequence,
            code: CONFLICTING_SESSION_IDS,
            bound: None,
            partial: false,
        };
        let projection = RecordProjection {
            observations: Vec::new(),
            quarantined: vec![left_out],
            bounded: Vec::new(),
            contained: None,
        };
        self.account_projected(&[record], projection);
    }

    fn project_records(&mut self, mut records: Vec<R>) -> Result<(), AcquisitionError> {
        let room = if self.large.is_some() && !self.sink.holds_unlisted_text() {
            Room::first(false)
        } else {
            self.room
        };
        let room = SourceRoom::settled(self.remaining, room);
        let mut projection = (self.project)(&records, room).map_err(map_canonical_error)?;
        if let Some(sizes) = &mut self.sizes {
            let sequence =
                |observation: &CanonicalObservationV2| observation.source().source_sequence();
            let records = projection
                .observations
                .chunk_by(|one, next| sequence(one) == sequence(next));
            sizes.extend(records.map(retained_bytes));
            return Ok(());
        }
        if let [record] = &mut records[..]
            && !projection.observations.is_empty()
            && (record.repeats_id() || !projection.observations.iter().all(|new| self.is_new(new)))
            && record.forget_id()
        {
            // It is known by its place instead, and costs no other record.
            projection = (self.project)(&records, room).map_err(map_canonical_error)?;
        }
        self.ids
            .extend(projection.observations.iter().filter_map(id_hash));
        // A record the source has no room for is readable.
        let too_long = |unit: &QuarantinedRecord| unit.code == UNBOUNDED_VALUE;
        self.readable |=
            !projection.observations.is_empty() || projection.quarantined.iter().any(too_long);
        if self.unreadable.is_none() {
            self.unreadable = projection.contained.take();
        }
        // Projection holds its observations to the limit it is given.
        if self.large.is_none() {
            let retained = retained_bytes(&projection.observations);
            self.remaining = self.remaining.saturating_sub(retained);
        }
        self.account_projected(&records, projection);
        Ok(())
    }

    fn account_projected(&mut self, records: &[R], projection: RecordProjection) {
        if self.unaccounted.is_none()
            && let Err(error) = self.account(records, projection)
        {
            self.unaccounted = Some(error);
            self.sink.discard();
            self.quarantined = Vec::new();
            self.bounded = Vec::new();
        }
    }

    fn is_new(&self, observation: &CanonicalObservationV2) -> bool {
        id_hash(observation).is_none_or(|id| !self.ids.contains(&id))
    }

    fn account(
        &mut self,
        records: &[R],
        projection: RecordProjection,
    ) -> Result<(), AcquisitionError> {
        let mut excluded = Excluded::new();
        let mut partial = BTreeMap::new();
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
        for unit in &projection.quarantined {
            let units = if unit.partial {
                &mut partial
            } else {
                &mut excluded
            };
            units.insert(unit.source_sequence, (unit.code, unit.bound));
        }
        let mut replaced = BTreeMap::<_, Vec<_>>::new();
        for unit in projection.bounded {
            replaced.entry(unit.source_sequence).or_default().push(unit);
        }
        for record in records {
            let facts = record.facts();
            if let (Some((latest, _)), Some(id), Ok(metadata)) =
                (&self.large, facts.session_id, facts.attestation)
            {
                self.accounting.describe(id, metadata, || latest.names(id));
            }
            if self.after_gap.remove(&facts.source_sequence) {
                self.quarantined.push(QuarantinedUnit {
                    session_id: facts.session_id.map(str::to_owned),
                    native_id: record.native_id(),
                    source_sequence: facts.source_sequence,
                    code: MISSING_RECORDS,
                    bound: None,
                });
            }
            if let Some(contained) = facts.contained {
                for units in [&mut excluded, &mut partial] {
                    if let Some((code, bound)) = units.get_mut(&facts.source_sequence)
                        && reported_code(code, contained) != *code
                    {
                        (*code, *bound) = (contained, None);
                    }
                }
            }
            let contained = facts.contained.map(|code| (code, None));
            let replaced = replaced.get(&facts.source_sequence);
            let partial = partial.get(&facts.source_sequence).copied();
            let unit = NativeUnit {
                session_id: facts.session_id,
                native_id: || record.native_id(),
                source_sequence: facts.source_sequence,
                kind: facts.kind,
                tool_names: facts.tool_names,
                timestamp: facts.timestamp,
                texts: facts.texts,
                replaced: replaced.is_some() || partial.is_some(),
            };
            let accounted = account_unit(
                &mut self.accounting,
                &mut excluded,
                &mut self.quarantined,
                unit,
            )?;
            if accounted {
                match &mut self.large {
                    Some((_, listing)) if self.bounded.len() >= MAX_LISTED_RECORDS => {
                        listing.unlisted_bounded += usize::from(replaced.is_some());
                    }
                    _ => self
                        .bounded
                        .extend(replaced.into_iter().flatten().map(|replaced| {
                            let (session_id, native_id) =
                                record.bounded_coordinates(&projection.observations);
                            BoundedUnit::new(session_id, native_id, replaced.clone())
                        })),
                }
                self.quarantined
                    .extend(partial.or(contained).map(|(code, bound)| QuarantinedUnit {
                        session_id: facts.session_id.map(str::to_owned),
                        native_id: record.native_id(),
                        source_sequence: facts.source_sequence,
                        code,
                        bound,
                    }));
            }
        }
        if let Some((_, listing)) = &mut self.large {
            listing.limit(&mut self.quarantined);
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
        if !self.readable
            && let Some(error) = self.unreadable.map(map_canonical_error).or(self.unowned)
        {
            return Err(error);
        }
        if let Some(error) = self.unaccounted {
            return Err(error);
        }
        let listing = self.large.map(|(_, listing)| listing).unwrap_or_default();
        let unlisted = listing.unlisted.into_iter();
        self.quarantined
            .extend(unlisted.map(|(code, count)| unnamed_unit(count, code)));
        Ok(AcquiredRecords {
            accounting: self.accounting,
            quarantined: self.quarantined,
            bounded: self.bounded,
            unlisted_bounded: listing.unlisted_bounded,
            injected: self.injected,
            cut: None,
        })
    }
}

/// At most how many retained bytes the observations of a source have, told from
/// its values without projecting them. Too high a bound costs a large source one
/// more pass over its records. With too low a one, records it has no room for
/// would be left out and reported, though shorter values would make room.
#[derive(Default)]
pub(crate) struct RetainedBound {
    /// Text as JSON, which an observation holds [`TEXT_COPIES`] times.
    text: usize,
    /// At most the observations.
    objects: usize,
}

/// How often the observations of a record can hold a text of it: as an argument,
/// in the text rules search and as the command, path or other fact it is.
const TEXT_COPIES: usize = 3;
/// The retained bytes of an observation besides its record's text.
const OBSERVATION_BYTES: usize = 192;

impl RetainedBound {
    /// Adds a record of `value` and of `outside` bytes, as JSON, not in it.
    pub(crate) fn add(&mut self, value: &Value, outside: usize) {
        self.text = self.text.saturating_add(outside);
        self.visit(value, 0, 0);
    }

    pub(crate) fn bytes(&self) -> usize {
        let text = self.text.saturating_mul(TEXT_COPIES);
        text.saturating_add(self.objects.saturating_mul(OBSERVATION_BYTES))
    }

    /// `name` is the length of the name of the member that holds `value`. The
    /// text rules search has it again before each string of a list, so `again`
    /// is that length there.
    fn visit(&mut self, value: &Value, name: usize, again: usize) {
        let bytes = match value {
            Value::String(value) => encoded_bound(value) + again,
            Value::Array(items) => {
                items.iter().for_each(|item| self.visit(item, name, name));
                items.len() + 2
            }
            Value::Object(members) => {
                self.objects += 1;
                let mut keys = 2;
                for (key, value) in members {
                    let name = encoded_bound(key) + 2;
                    keys += name;
                    self.visit(value, name, 0);
                }
                keys
            }
            _ => NUMBER_BYTES,
        };
        self.text = self.text.saturating_add(bytes);
    }
}

const NUMBER_BYTES: usize = 32;

/// At most the length of `text` as JSON, however it is normalized.
pub(crate) fn encoded_bound(text: &str) -> usize {
    let bytes = text.bytes().map(|byte| match byte {
        b'\n' | b'\r' | b'\t' => 2,
        // A word list is one command as well, where each word is quoted.
        b'"' | b'\\' | b'\'' => 3,
        0..0x20 => 6,
        0x20..0x80 => 1,
        // Normalization makes no text more than three times as long.
        0x80.. => 3,
    });
    bytes.sum::<usize>() + 2
}

/// Every native record of a source, as its second pass maps them.
#[cfg(test)]
pub(crate) fn read_native_records<T: RecordReader>(
    source: &Source,
    mut reader: T,
) -> Result<Vec<T::Record>, SourceReadError> {
    let read = read_values(source, SourceAccess::ByName, &mut reader, || true)?;
    for value in read.values.iter() {
        reader.read(&value)?;
    }
    reader.rewind(read.bytes)?;
    let values = read.values.iter();
    values.map(|value| reader.read(&value)).collect()
}
