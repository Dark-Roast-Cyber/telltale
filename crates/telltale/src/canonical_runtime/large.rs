//! A source over the size that is read whole or not at all: its observations are
//! evaluated as they are made, and none is held.
use super::*;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use telltale_detect::v2::actions::stream::{SourceStream, StreamedSource};
use telltale_schema::observation::{CanonicalObservationV2, SourceScale};
use telltale_sources::acquisition::{
    LatestSessions, MAX_WHOLE_SOURCE_BYTES, ObservationSink, acquire_large_source,
};

/// Whether the source is one that is read this way, and over that size now. One
/// that grows past it later is a failure of this read, as before, and large at the
/// next.
pub(crate) fn reads_as_it_comes(resolved: &Source) -> bool {
    #[cfg(test)]
    let most = tests::whole_source_bytes().unwrap_or(MAX_WHOLE_SOURCE_BYTES);
    #[cfg(not(test))]
    let most = MAX_WHOLE_SOURCE_BYTES;
    reads_large_sources(resolved)
        && std::fs::metadata(&resolved.path).is_ok_and(|file| file.len() > most as u64)
}

/// Units of sessions that are not evaluated which a source lists.
const MAX_LISTED_UNITS: usize = 65_536;

/// What is reported of the sessions of which nothing is evaluated.
#[derive(Default)]
struct LeftOut {
    sessions: SessionsLeftOut,
    /// The first of their units, how many more there are, and the last.
    units: Vec<QuarantinedUnit>,
    unlisted_units: usize,
    last: Option<QuarantinedUnit>,
    /// The sessions of which no unit is listed, by the hash of their ID.
    unlisted: HashSet<u64>,
    hasher: RandomState,
}

impl LeftOut {
    fn add(&mut self, observation: &CanonicalObservationV2) {
        let ids = &mut self.sessions.ids;
        let id = observation.session_id().map(CorrelationId::value);
        let unit = window_unit(observation);
        // The observations of one unit follow each other.
        let same = |last: &QuarantinedUnit| {
            last.session_id == unit.session_id
                && last.native_id == unit.native_id
                && (!unit.native_id.is_empty() || last.source_sequence == unit.source_sequence)
        };
        let new = !self.last.as_ref().is_some_and(same);
        if new {
            self.last = Some(unit.clone());
        }
        if self.units.len() < MAX_LISTED_UNITS {
            if new {
                self.units.push(unit);
            }
            if let Some(id) = id.filter(|id| !ids.contains(*id)) {
                ids.insert(id.to_owned());
            }
        } else {
            self.unlisted_units += usize::from(new);
            if let Some(id) = id.filter(|id| !ids.contains(*id)) {
                self.unlisted.insert(self.hasher.hash_one(id));
            }
        }
    }

    fn finish(mut self) -> (SessionsLeftOut, Vec<QuarantinedUnit>, usize) {
        self.sessions.unlisted = self.unlisted.len();
        (self.sessions, self.units, self.unlisted_units)
    }
}

/// Evaluates observations as acquisition hands them over.
struct Evaluating<'a> {
    source: StreamedSource<'a>,
    control: Option<&'a telltale_detect::v2::ScanControl>,
    work: EvaluationWorkBudget,
    stream: Option<Result<SourceStream<'a>, ProcessingError>>,
    latest: LatestSessions,
    left_out: LeftOut,
    /// How many observations came so far.
    taken: i64,
    stopped: Option<telltale_detect::v2::ScanStop>,
}

impl ObservationSink for Evaluating<'_> {
    fn start(&mut self, scale: SourceScale, latest: &LatestSessions) {
        self.latest = latest.clone();
        self.work = EvaluationWorkBudget::for_source(scale).limiting_output();
        if let Some(control) = self.control {
            self.work = std::mem::take(&mut self.work).with_control(control.clone());
        }
        self.stream = Some(SourceStream::new(self.source, &self.work));
    }

    fn stops(&mut self) -> bool {
        let control = self.control.filter(|_| self.stopped.is_none());
        self.stopped = control.map_or(self.stopped, |control| control.stop_reason());
        self.stopped.is_some()
    }

    /// Long text of unlisted tools costs no other call its evaluation: of a source
    /// held whole it is left out of a second reading, and here, as this source is
    /// read once, of what comes after half of the allowance is spent.
    fn holds_unlisted_text(&mut self) -> bool {
        !self.work.is_half_used()
    }

    fn take(&mut self, mut observations: Vec<CanonicalObservationV2>) {
        // This source is read once, so nothing of a long result may take the work that
        // what comes later needs.
        let calls = observations.iter_mut();
        calls.for_each(CanonicalObservationV2::drop_result_ends);
        if self.latest.leaves_out() {
            observations.retain(|observation| {
                let evaluated = self.latest.holds(observation);
                let sessions = &mut self.left_out.sessions;
                sessions.note(observation, self.taken, evaluated);
                self.taken += 1;
                if !evaluated {
                    self.left_out.add(observation);
                }
                evaluated
            });
        }
        if let Some(Ok(stream)) = &mut self.stream {
            stream.read(observations);
        }
    }

    fn discard(&mut self) {
        self.stream = None;
        self.left_out = LeftOut::default();
    }
}

pub(super) fn process(
    source: &Source,
    resolved: &Source,
    instance: &CorrelationId,
    observed_at: ObservedAt,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    control: Option<&telltale_detect::v2::ScanControl>,
) -> Result<SourceResult, SourceFailure> {
    let mut sink = Evaluating {
        source: StreamedSource {
            client: source.client,
            source_id: &source.source_id,
            source_instance: instance,
            rules: context.rules,
            process: context.process,
            detailed,
            tokenization: context.tokenization.map(|tokenization| tokenization.rules),
        },
        control,
        work: EvaluationWorkBudget::default(),
        stream: None,
        latest: LatestSessions::default(),
        left_out: LeftOut::default(),
        taken: 0,
        stopped: None,
    };
    let fail = |stage, acquisition, processing| SourceFailure {
        stage,
        progress: AcquisitionProgress::None,
        acquisition,
        processing,
        unreadable: None,
    };
    // Its actions get no links to session records, whose reader holds a source
    // whole.
    let read = acquire_large_source(
        resolved,
        AcquisitionOptions::new(observed_at),
        context.large_source_bytes,
        &mut sink,
    );
    if let Some(stop) = sink.stopped {
        // No session is finished before the last record was read.
        let progress = AcquisitionProgress::None;
        return Ok(stopped_without_findings(stop, progress, context, detailed));
    }
    let read = read.map_err(|error| fail(FailureStage::Acquisition, Some(error), None))?;
    let mut batch = read.batch;
    // Why the end is missing stays the last unit, whatever is added.
    let missing_end = if read.read_in_part {
        batch.quarantined.pop()
    } else {
        None
    };
    let Evaluating {
        work,
        stream,
        left_out,
        ..
    } = sink;
    let result = stream
        .unwrap_or(Err(ProcessingError::Evaluation))
        .and_then(SourceStream::finish)
        .map_err(|error| fail(FailureStage::Evaluation, None, Some(error)))
        .and_then(|streamed| {
            let units = streamed
                .unevaluated
                .into_iter()
                .map(|place| QuarantinedUnit {
                    session_id: place.session_id,
                    native_id: String::new(),
                    source_sequence: place.source_sequence.unwrap_or_default(),
                    code: EVALUATION_CAPACITY_EXCEEDED,
                    bound: None,
                });
            let mut unevaluated = units.collect::<Vec<_>>();
            unevaluated.dedup();
            let (sessions_left_out, units, unlisted_units) = left_out.finish();
            batch.quarantined.extend(units);
            let evaluated = Evaluated {
                evaluation: streamed.evaluation,
                accounting: std::mem::take(&mut batch.accounting),
                quarantined: std::mem::take(&mut batch.quarantined),
                bounded: std::mem::take(&mut batch.bounded),
                unevaluated,
                sessions_left_out,
            };
            // A comparison would need the observations once more.
            let compare = |evaluation: &CanonicalSourceEvaluation| {
                let compared = context.pre_policy_rules.is_some();
                (compared && evaluation.interruption().is_none())
                    .then_some(Err(PolicyMatchAccountingError))
            };
            let mut result = report(source, &batch, context, detailed, &work, evaluated, compare)?;
            result.quarantined.extend(missing_end);
            result.large = Some(LargeSourceReport {
                incomplete: read.read_in_part,
                may_read_more: read.may_read_more,
                unlisted_units: streamed.unlisted_records + unlisted_units,
                unlisted_bounded: read.unlisted_bounded,
            });
            Ok(result)
        });
    let progress = AcquisitionProgress::None;
    match stopped_on_capacity(&result, &work, progress, context, detailed) {
        Some(stopped) => Ok(stopped),
        None => result,
    }
}

#[cfg(test)]
pub(super) mod tests;
