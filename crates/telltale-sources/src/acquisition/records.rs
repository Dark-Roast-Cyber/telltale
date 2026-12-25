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
    MISSING_RECORDS, UNBOUNDED_VALUE, UNUSABLE_RECORD_ID, add_code, reported_code,
};
use super::transcript::{InjectedText, InjectedTexts};
use super::{
    AMBIGUOUS_SESSION_IDENTITY, AccountingBuilder, AcquisitionError, BoundedUnit, CanonicalError,
    Excluded, NativeUnit, QuarantinedRecord, QuarantinedUnit, RecordProjection, Room,
    SessionMetadata, SourceAccess, SourceRoom, account_unit, ambiguous_sessions, fair_share,
    map_canonical_error, map_source_read, retained_bytes, unit_tool_calls,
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

    /// Whether the source lacks records before the one read last, by the
    /// numbers it gives them. That is listed beside whatever is wrong with it.
    fn follows_a_gap(&self) -> bool {
        false
    }

    /// Whether the source ends before records it says it has.
    fn ends_in_a_gap(&self) -> bool {
        false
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

/// The admitted parts of a per-record source.
pub(super) struct AcquiredRecords {
    pub(super) observations: Vec<CanonicalObservationV2>,
    pub(super) accounting: AccountingBuilder,
    pub(super) quarantined: Vec<QuarantinedUnit>,
    pub(super) bounded: Vec<BoundedUnit>,
    /// Of every record, also one that is quarantined.
    pub(super) injected: InjectedTexts,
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

/// Reads a JSONL source through an adapter's `reader`. `project` maps adjacent
/// records within the retained bytes it is given.
pub(super) fn acquire_jsonl_records<T: RecordReader>(
    source: &Source,
    reading: SourceReading<'_>,
    mut reader: T,
    mut project: impl FnMut(&[T::Record], SourceRoom) -> Result<RecordProjection, CanonicalError>,
) -> Result<(AcquiredRecords, SourceScale), AcquisitionError> {
    let SourceReading {
        access,
        new_accounting,
        mut room,
        strict,
    } = reading;
    let read_error = |error| map_source_read(error, access);
    let (values, bytes, no_objects) =
        read_values(source, access, &mut reader).map_err(read_error)?;
    let mut accounting = new_accounting();
    let mut counted = Ok(());
    let mut sessions = Sessions::default();
    let mut retained = RetainedBound::default();
    for value in values.iter() {
        retained.add(&value, reader.outside(&value));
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
    let recount = reader.rewind(bytes).map_err(read_error)?;
    if recount || !ambiguous.is_empty() {
        // Rare, and known only now: what was counted took a session for the one
        // its ID is reported as, or a record for another kind than it is.
        accounting = new_accounting();
        counted = Ok(());
        let mut reader = reader.clone();
        for value in values.iter() {
            let record = reader.read(&value).map_err(read_error)?;
            counted = count(&mut accounting, &record, &ambiguous);
            if counted.is_err() {
                break;
            }
        }
    }
    counted?;
    let scale = SourceScale::for_source_bytes(bytes);
    let limit = scale.apply(MAX_CANONICAL_RETAINED_BYTES);
    if !strict && retained.bytes() > limit {
        room = room_within(limit, room, &mut project, |run| {
            let mut reader = reader.clone();
            for value in values.iter() {
                run.record(reader.read(&value).map_err(read_error)?)?;
            }
            Ok(())
        })?;
    }
    let mut run = RecordRun::new(accounting, ambiguous, limit, room, project);
    let mut records = 0;
    for value in values.into_values() {
        let record = reader.read(&value).map_err(read_error)?;
        // Its record holds what is projected of it.
        drop(value);
        if reader.follows_a_gap() {
            run.after_gap.insert(record.facts().source_sequence);
        }
        records += 1;
        run.record(record)?;
    }
    match run.finish() {
        Ok(mut acquired) => {
            if reader.ends_in_a_gap() {
                acquired.quarantined.push(QuarantinedUnit {
                    session_id: None,
                    native_id: String::new(),
                    source_sequence: records,
                    code: MISSING_RECORDS,
                    bound: None,
                });
            }
            Ok((acquired, scale))
        }
        // Nothing of the source is read, so what it is not comes first.
        Err(AcquisitionError::CanonicalMapping { .. }) if no_objects => {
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

/// The value of each line, null for one that does not decode, which no reader
/// takes for a record, the number of bytes read, and whether a line is no
/// object.
fn read_values(
    source: &Source,
    access: SourceAccess<'_>,
    reader: &mut impl RecordReader,
) -> Result<(HeldValues, usize, bool), SourceReadError> {
    let mut values = HeldValues::default();
    let (mut objects, mut others) = (false, false);
    let bytes = each_jsonl_value(source, access, reader.is_strict(), |value| {
        let mut value = value.unwrap_or_default();
        objects |= value.is_object();
        others |= !value.is_object();
        reader.observe(&mut value);
        values.push(&value);
    })?;
    if others && !objects {
        // Then the source is of another form, not some of its lines damaged.
        return Err(no_object(source));
    }
    Ok((values, bytes, others))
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
        let mut run = RecordRun::new(
            AccountingBuilder::default(),
            BTreeSet::new(),
            usize::MAX,
            room,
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
    mut project: impl FnMut(&[R], SourceRoom) -> Result<RecordProjection, CanonicalError>,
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
    if bound > limit {
        room = room_within(limit, room, &mut project, |run| {
            let mut records = records.iter().cloned();
            records.try_for_each(|record| run.record(record))
        })?;
    }
    let mut run = RecordRun::new(accounting, ambiguous, limit, room, project);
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
struct RecordRun<R, P> {
    project: P,
    accounting: AccountingBuilder,
    ambiguous: BTreeSet<String>,
    /// The retained bytes that observations may still take.
    remaining: usize,
    /// What each record has room for.
    room: Room,
    /// The retained bytes of each record, of a run that keeps nothing else.
    sizes: Option<Vec<usize>>,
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
    /// The ids of the observations so far, see [`id_hash`].
    ids: HashSet<u128>,
    /// The open run's records before which others are missing, by position.
    after_gap: BTreeSet<u64>,
}

impl<R, P> RecordRun<R, P>
where
    R: NativeRecord,
    P: FnMut(&[R], SourceRoom) -> Result<RecordProjection, CanonicalError>,
{
    fn new(
        accounting: AccountingBuilder,
        ambiguous: BTreeSet<String>,
        limit: usize,
        room: Room,
        project: P,
    ) -> Self {
        Self {
            project,
            accounting,
            ambiguous,
            remaining: limit,
            room,
            sizes: None,
            observations: Vec::new(),
            quarantined: Vec::new(),
            bounded: Vec::new(),
            injected: InjectedTexts::new(),
            run: Vec::new(),
            unaccounted: None,
            unreadable: None,
            readable: false,
            ids: HashSet::new(),
            after_gap: BTreeSet::new(),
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
        self.project_records(vec![record])
    }

    fn close_run(&mut self) -> Result<(), AcquisitionError> {
        let run = std::mem::take(&mut self.run);
        if run.is_empty() {
            return Ok(());
        }
        self.project_records(run)
    }

    fn project_records(&mut self, mut records: Vec<R>) -> Result<(), AcquisitionError> {
        let room = SourceRoom::settled(self.remaining, self.room);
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
        let retained = retained_bytes(&projection.observations);
        // Projection holds its observations to the limit it is given.
        self.remaining = self.remaining.saturating_sub(retained);
        if self.unaccounted.is_none()
            && let Err(error) = self.account(&records, projection)
        {
            self.unaccounted = Some(error);
            self.observations = Vec::new();
            self.quarantined = Vec::new();
            self.bounded = Vec::new();
        }
        Ok(())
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
                    .extend(partial.or(contained).map(|(code, bound)| QuarantinedUnit {
                        session_id: facts.session_id.map(str::to_owned),
                        native_id: record.native_id(),
                        source_sequence: facts.source_sequence,
                        code,
                        bound,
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
    let (values, bytes, _) = read_values(source, SourceAccess::ByName, &mut reader)?;
    for value in values.iter() {
        reader.read(&value)?;
    }
    reader.rewind(bytes)?;
    values.iter().map(|value| reader.read(&value)).collect()
}
