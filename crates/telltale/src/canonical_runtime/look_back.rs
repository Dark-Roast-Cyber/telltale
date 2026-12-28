//! Chains that began before what a routine read selects.
//!
//! What the read selected is evaluated as ever, and that result stands. Each
//! session with earlier rows is then evaluated once more together with them, in the
//! room that is left. That reading counts only where a selected row completes a chain
//! whose first step is an earlier one, and any failure of it is as if there were no
//! earlier rows. Process chains are not looked for here.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use telltale_detect::v2::{DetectionMatches, is_exportable, links_begun_in};
use telltale_schema::event::{EVIDENCE_OMITTED_FIELD, Evidence};
use telltale_schema::observation::CanonicalObservationV2;
use telltale_sources::acquisition::{EarlierObservation, TranscriptPositions};

/// The detection of a session together with what it did before.
#[derive(Clone, Debug)]
pub struct LookedBack {
    pub event: Event,
    pub matches: DetectionMatches,
    /// The links that something read now completes, as `matches` has them. The event
    /// does not have to show them.
    pub links: Vec<[u8; 16]>,
    /// The [`Event::event_id`] of the session's detection without its earlier rows,
    /// if it has one of which `event` says everything. One that says more stays beside
    /// `event`.
    pub replaces: Option<String>,
    session: String,
}

type Sessions<'a> = BTreeMap<&'a str, Vec<&'a EarlierObservation>>;

fn by_session(batch: &AcquisitionBatch) -> Sessions<'_> {
    let mut sessions = Sessions::new();
    for earlier in &batch.look_back {
        if let Some(session) = earlier.observation.session_id() {
            sessions.entry(session.value()).or_default().push(earlier);
        }
    }
    sessions
}

/// The sessions of `batch` that complete a chain which began in their earlier rows.
pub(super) fn sessions(
    source: &Source,
    instance: &CorrelationId,
    batch: &AcquisitionBatch,
    context: SourceContext<'_>,
    result: &SourceResult,
    work: &EvaluationWorkBudget,
) -> Vec<LookedBack> {
    let earlier = by_session(batch);
    let mut selected = BTreeMap::<_, Vec<_>>::new();
    for observation in &batch.observations {
        if let Some(session) = observation.session_id()
            && earlier.contains_key(session.value())
        {
            selected
                .entry(session.value())
                .or_default()
                .push(observation);
        }
    }
    let mut found = Vec::new();
    for (session, selected) in selected {
        let earlier = &earlier[session];
        let mut observations = earlier
            .iter()
            .map(|earlier| &earlier.observation)
            .chain(selected)
            .cloned()
            .collect::<Vec<_>>();
        observations.sort_by_key(|observation| observation.source().source_sequence());
        let ids = earlier.iter().map(|earlier| &earlier.observation);
        let ids = ids.map(CanonicalObservationV2::observation_id).collect();
        let looked_back =
            session_with(source, instance, &observations, &ids, context, result, work);
        found.extend(
            looked_back.map(|(mut event, mut matches, links)| LookedBack {
                replaces: replaced(result, &mut event, &mut matches),
                event,
                matches,
                links,
                session: session.to_owned(),
            }),
        );
    }
    found
}

fn session_with(
    source: &Source,
    instance: &CorrelationId,
    observations: &[CanonicalObservationV2],
    earlier: &BTreeSet<&str>,
    context: SourceContext<'_>,
    result: &SourceResult,
    work: &EvaluationWorkBudget,
) -> Option<(Event, DetectionMatches, Vec<[u8; 16]>)> {
    let context = SourceContext {
        process: None,
        ..context
    };
    let config = context.tokenization.map(|tokens| tokens.rules.config());
    let tokenized = config.map(|config| {
        let charge = &mut |bytes| work.charge(bytes);
        telltale_schema::tokenization::tokenize(observations, config, charge)
    });
    let tokenized = tokenized.transpose().ok()?;
    let observations = tokenized
        .as_ref()
        .map_or(observations, |tokenized| &tokenized.observations);
    let input = CanonicalSourceInput {
        client: source.client,
        source_id: &source.source_id,
        source_instance: Some(instance),
        observations,
    };
    let evaluation = evaluate(input, context, tokenized.as_ref(), None, work).ok()?;
    if evaluation.interruption().is_some() || !evaluation.unevaluated().is_empty() {
        return None;
    }
    let links = links_begun_in(observations, &evaluation, earlier);
    if links.is_empty() {
        return None;
    }
    let known = result.accounting.sessions.iter();
    let sessions = known
        .filter(|known| Some(&known.session_id) == observations[0].session_id())
        .map(|known| Event3SessionMetadata {
            session_id: &known.session_id,
            agent: known.metadata.agent.known(),
            model: known.metadata.model.known(),
            provider: known.metadata.provider.known(),
        })
        .collect::<Vec<_>>();
    let context = Event3CompatibilityContext {
        source_path_hash: &path_hash(&source.path),
        sessions: &sessions,
        risk_thresholds: context.risk_thresholds,
    };
    let mut projected = project_event3(&evaluation, &context).ok()?;
    let (event, matches) = projected
        .events
        .pop()
        .zip(projected.detection_matches.pop())?;
    (event.event_id == matches.event_id).then_some((event, matches, links))
}

/// The session's detection in `result`, if `event` takes over all it says.
fn replaced(
    result: &SourceResult,
    event: &mut Event,
    matches: &mut DetectionMatches,
) -> Option<String> {
    let mut detections = rule_detections(result);
    let (before, known) = detections.find(|(before, _)| before.session_id == event.session_id)?;
    take_over(event, matches, before, known).then(|| known.event_id.clone())
}

/// Adds what the session's detection without its earlier rows shows and `event` does
/// not: of some rules an event shows the first match alone, and that is now an
/// earlier one. Leaves `event` as it is where that is not possible.
fn take_over(
    event: &mut Event,
    matches: &mut DetectionMatches,
    before: &Event,
    known: &DetectionMatches,
) -> bool {
    if !says_all_of(event, before) {
        return false;
    }
    // Each matched text is followed by its observation.
    let parts = |event: &Event| {
        let items = event.evidence.iter();
        let items = items.filter(|item| item.field != EVIDENCE_OMITTED_FIELD);
        let items = items.cloned().collect::<Vec<_>>();
        items.chunks(2).map(<[_]>::to_vec).collect::<Vec<_>>()
    };
    let key = |part: &[Evidence]| {
        let items = part.iter().cloned();
        let items = items.map(|item| (item.field, item.rule_id, item.hash));
        items.collect::<Vec<_>>()
    };
    let shown = parts(event);
    let shown = shown.iter().map(|part| key(part)).collect::<BTreeSet<_>>();
    let mut whole = event.clone();
    let missing = parts(before).into_iter();
    let missing = missing.filter(|part| !shown.contains(&key(part)));
    whole.evidence.extend(missing.flatten());
    if whole.evidence.len() > event.evidence.len() {
        if !is_exportable(&whole) {
            return false;
        }
        *event = whole;
    }
    let add = |shown: &mut Vec<[u8; 16]>, others: &[[u8; 16]]| {
        for id in others {
            if !shown.contains(id) {
                shown.push(*id);
            }
        }
    };
    add(&mut matches.shown, &known.shown);
    for (rule, ids) in &known.shown_by {
        add(matches.shown_by.entry(rule.clone()).or_default(), ids);
    }
    true
}

fn rule_detections(result: &SourceResult) -> impl Iterator<Item = (&Event, &DetectionMatches)> {
    let events = result.events.iter();
    let events = events.map(|event| (event.event_id.as_str(), event));
    let events = events.collect::<BTreeMap<_, _>>();
    let matches = result.detection_matches.iter();
    matches.filter_map(move |matches| Some((*events.get(matches.event_id.as_str())?, matches)))
}

fn says_all_of(event: &Event, other: &Event) -> bool {
    event.risk_score >= other.risk_score
        && other
            .rule_ids
            .iter()
            .all(|rule| event.rule_ids.contains(rule))
}

/// `batch` with the earlier rows of the sessions in `found`, accounted for as in
/// `result`: they were counted when they were read first.
pub(super) fn with_sessions(
    mut batch: AcquisitionBatch,
    found: &[LookedBack],
    result: &SourceResult,
) -> AcquisitionBatch {
    let found = found
        .iter()
        .map(|found| found.session.as_str())
        .collect::<BTreeSet<_>>();
    let positions = std::mem::take(&mut batch.transcript_positions);
    let selected = std::mem::take(&mut batch.observations);
    let mut rows = std::mem::take(&mut batch.look_back)
        .into_iter()
        .map(|earlier| (earlier.observation, earlier.position))
        .filter(|(row, _)| {
            row.session_id()
                .is_some_and(|id| found.contains(id.value()))
        })
        .collect::<Vec<_>>();
    let places = (0..selected.len()).map(|index| positions.get(index));
    rows.extend(selected.into_iter().zip(places));
    // The order of the acquisition.
    rows.sort_by(|(left, _), (right, _)| {
        let key = |row: &CanonicalObservationV2| row.source().source_sequence();
        let session =
            |row: &CanonicalObservationV2| row.session_id().map(|id| id.value().to_owned());
        (session(left), key(left)).cmp(&(session(right), key(right)))
    });
    let (observations, places) = rows.into_iter().unzip();
    batch.observations = observations;
    batch.transcript_positions = match positions {
        TranscriptPositions::Rows { unfound, .. } => TranscriptPositions::Rows {
            positions: places,
            unfound,
        },
        other => other,
    };
    batch.accounting = result.accounting.clone();
    batch.quarantined = result.quarantined.clone();
    batch.bounded = result.bounded.clone();
    batch
}

/// The findings of `whole`, if it has all of `result`, and `result` otherwise.
pub(super) fn better(result: SourceResult, whole: Option<SourceResult>) -> SourceResult {
    match whole.and_then(|whole| with_all_of(whole, &result)) {
        Some(whole) => SourceResult {
            events: whole.events,
            occurrences: whole.occurrences,
            action_findings: whole.action_findings,
            detection_matches: whole.detection_matches,
            omissions: whole.omissions,
            ..result
        },
        None => result,
    }
}

fn with_all_of(mut whole: SourceResult, result: &SourceResult) -> Option<SourceResult> {
    let mut omissions = whole.omissions;
    omissions.evidence_matches = result.omissions.evidence_matches;
    if whole.interruption.is_some()
        || whole.completion != result.completion
        || whole.visibility_limits != result.visibility_limits
        || whole.quarantined != result.quarantined
        || omissions != result.omissions
    {
        return None;
    }
    let mut places = BTreeMap::new();
    for (place, matches) in whole.detection_matches.iter().enumerate() {
        let mut events = whole.events.iter();
        let event = events.position(|event| event.event_id == matches.event_id)?;
        places.insert(whole.events[event].session_id.clone(), (event, place));
    }
    for (before, known) in rule_detections(result) {
        let (event, matches) = *places.get(&before.session_id)?;
        let event = &mut whole.events[event];
        let matches = &mut whole.detection_matches[matches];
        if !take_over(event, matches, before, known) {
            return None;
        }
    }
    let mut events = BTreeMap::<_, Vec<_>>::new();
    for event in &whole.events {
        let kind = (
            &event.session_id,
            &event.event_type,
            event.process.is_some(),
        );
        events.entry(kind).or_default().push(event);
    }
    let mut actions = BTreeMap::<_, Vec<_>>::new();
    for action in &whole.action_findings {
        let known = actions.entry(action.observation_id()).or_default();
        known.push(action);
    }
    let has_events = result.events.iter().all(|event| {
        let kind = (
            &event.session_id,
            &event.event_type,
            event.process.is_some(),
        );
        let mut events = events.get(&kind).into_iter().flatten();
        events.any(|other| says_all_of(other, event))
    });
    let has_actions = result.action_findings.iter().all(|action| {
        let mut others = actions.get(action.observation_id()).into_iter().flatten();
        others.any(|other| {
            let rules = other.rule_ids();
            other.detector_kind() == action.detector_kind()
                && other.replay_identity() == action.replay_identity()
                && action.rule_ids().iter().all(|rule| rules.contains(rule))
        })
    });
    (has_events && has_actions).then_some(whole)
}
