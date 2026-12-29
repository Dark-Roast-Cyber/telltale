//! Chains that began before what a routine read selects.
//!
//! What the read selected is evaluated as ever, and that result stands. Each
//! session with earlier rows is then evaluated once more together with them, in the
//! room that is left. That reading counts only where a selected row completes a chain
//! whose first step is an earlier one, and any failure of it is as if there were no
//! earlier rows. Process chains are not looked for here: those of the selected rows
//! are in the result already, and stay as they are.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use telltale_detect::v2::event3::ProjectedOccurrence;
use telltale_detect::v2::session::order_canonical_session_observations;
use telltale_detect::v2::{
    ActionFinding, DetailedEvaluationOptions, DetectionMatches, OutputOmissions, ReplayIdentity,
    as_reported, is_exportable, links_begun_in,
};
use telltale_schema::event::{
    EVIDENCE_OMITTED_FIELD, Evidence, TimelineAnchor, canonicalize_timeline_anchors,
};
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
}

/// [`LookedBack`] with what a detailed scan reports beside it.
pub(super) struct Found {
    pub(super) looked_back: LookedBack,
    occurrences: Vec<ProjectedOccurrence>,
    /// The ordinary actions of the session with its earlier rows, if all are there.
    actions: Option<Vec<ActionFinding>>,
    /// Matches that the event does not show.
    omitted: usize,
    /// The observations of its earlier rows.
    earlier: Vec<String>,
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
    detailed: Option<&DetailedEvaluationOptions>,
    result: &SourceResult,
    work: &EvaluationWorkBudget,
) -> Vec<Found> {
    let earlier = by_session(batch);
    let mut selected = BTreeMap::<_, Vec<_>>::new();
    for (index, observation) in batch.observations.iter().enumerate() {
        if let Some(session) = observation.session_id()
            && earlier.contains_key(session.value())
        {
            let position = batch.transcript_positions.get(index);
            let selected = selected.entry(session.value()).or_default();
            selected.push((observation, position));
        }
    }
    let mut found = Vec::new();
    for (session, selected) in selected {
        let earlier = &earlier[session];
        let mut rows = earlier
            .iter()
            .map(|earlier| (&earlier.observation, earlier.position))
            .chain(selected)
            .collect::<Vec<_>>();
        rows.sort_by_key(|(observation, _)| observation.source().source_sequence());
        let (observations, positions) = rows.into_iter().map(|(row, at)| (row.clone(), at)).unzip();
        let ids = earlier.iter().map(|earlier| &earlier.observation);
        let ids = ids.map(CanonicalObservationV2::observation_id).collect();
        let rows = AcquisitionBatch {
            observations,
            transcript_positions: match &batch.transcript_positions {
                TranscriptPositions::Rows { unfound, .. } => TranscriptPositions::Rows {
                    positions,
                    unfound: unfound.clone(),
                },
                other => other.clone(),
            },
            ..without_rows(batch)
        };
        found.extend(session_with(
            source, instance, &rows, &ids, context, detailed, result, work,
        ));
    }
    found
}

#[expect(clippy::too_many_arguments, reason = "one session of one evaluation")]
fn session_with(
    source: &Source,
    instance: &CorrelationId,
    rows: &AcquisitionBatch,
    earlier: &BTreeSet<&str>,
    context: SourceContext<'_>,
    detailed: Option<&DetailedEvaluationOptions>,
    result: &SourceResult,
    work: &EvaluationWorkBudget,
) -> Option<Found> {
    let context = SourceContext {
        process: None,
        ..context
    };
    let config = context.tokenization.map(|tokens| tokens.rules.config());
    let tokenized = config.map(|config| {
        let charge = &mut |bytes| work.charge(bytes);
        telltale_schema::tokenization::tokenize(&rows.observations, config, charge)
    });
    let tokenized = tokenized.transpose().ok()?;
    let observations = tokenized
        .as_ref()
        .map_or(&*rows.observations, |tokenized| &tokenized.observations);
    let input = CanonicalSourceInput {
        client: source.client,
        source_id: &source.source_id,
        source_instance: Some(instance),
        observations,
    };
    let evaluation = evaluate(input, context, tokenized.as_ref(), detailed, work).ok()?;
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
    let mut event = projected.events.pop()?;
    let mut matches = projected.detection_matches.pop()?;
    if event.event_id != matches.event_id || !projected.events.is_empty() {
        return None;
    }
    let mut occurrences = projected.occurrences;
    // Where the call that was in one place of the selected rows is among all.
    let mut ordered = observations.iter().collect::<Vec<_>>();
    order_canonical_session_observations(&mut ordered);
    let places = ordered.iter().enumerate();
    let places = places.filter(|(_, row)| !earlier.contains(row.observation_id()));
    let places = places.map(|(place, _)| place).collect::<Vec<_>>();
    let replaces = replaced(result, &mut event, &mut matches, &mut occurrences, &places);
    let mut actions = projected.action_findings;
    let whole = has_all_actions(&projected.omissions)
        && detailed.is_some()
        && crate::session_records::link_actions(rows, &mut actions).is_ok();
    Some(Found {
        looked_back: LookedBack {
            replaces,
            event,
            matches,
            links,
        },
        occurrences,
        actions: whole.then_some(actions),
        omitted: projected.omissions.evidence_matches,
        earlier: earlier.iter().map(|id| (*id).to_owned()).collect(),
    })
}

fn has_all_actions(omissions: &OutputOmissions) -> bool {
    let mut omissions = *omissions;
    omissions.evidence_matches = 0;
    omissions.is_empty()
}

/// The session's detection in `result`, if `event` takes over all it says.
fn replaced(
    result: &SourceResult,
    event: &mut Event,
    matches: &mut DetectionMatches,
    occurrences: &mut Vec<ProjectedOccurrence>,
    places: &[usize],
) -> Option<String> {
    let mut detections = rule_detections(result);
    let (before, known) = detections.find(|(before, _)| before.session_id == event.session_id)?;
    if !take_over(event, matches, before, known, places) {
        return None;
    }
    let mut events = result.events.iter();
    let place = events.position(|event| event.event_id == known.event_id)?;
    let shown = result.occurrences.iter();
    let shown = shown.filter(|occurrence| occurrence.finding_index == place);
    add_occurrences(occurrences, shown, event, places);
    Some(known.event_id.clone())
}

/// Adds what the session's detection without its earlier rows shows and `event` does
/// not: of some rules an event shows the first match alone, and that is now an
/// earlier one. Leaves `event` as it is where that is not possible.
fn take_over(
    event: &mut Event,
    matches: &mut DetectionMatches,
    before: &Event,
    known: &DetectionMatches,
    places: &[usize],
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
    if !add_anchors(&mut whole, matches, before, places) {
        return false;
    }
    if whole.evidence.len() > event.evidence.len()
        || whole.timeline_anchors != event.timeline_anchors
    {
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

/// Adds the anchors of `before`, each at the place its call has in `event`.
fn add_anchors(
    event: &mut Event,
    matches: &DetectionMatches,
    before: &Event,
    places: &[usize],
) -> bool {
    // A rule without matches of its own is a modifier, and every anchor names it.
    let modifiers = event.rule_ids.iter();
    let modifiers = modifiers.filter(|rule| !matches.rule_digests.contains_key(*rule));
    let modifiers = modifiers.cloned().collect::<Vec<_>>();
    let anchors = &mut event.timeline_anchors;
    for before in &before.timeline_anchors {
        let Some(place) = places.get(before.entry_index).copied() else {
            return false;
        };
        let known = anchors.iter_mut().find(|known| known.entry_index == place);
        let anchor = match known {
            Some(anchor) => anchor,
            None => {
                let categories = event.categories.clone();
                anchors.push(TimelineAnchor {
                    entry_index: place,
                    rule_ids: modifiers.clone(),
                    categories,
                    evidence_fields: Vec::new(),
                });
                let added = anchors.len() - 1;
                &mut anchors[added]
            }
        };
        for (known, more) in [
            (&mut anchor.rule_ids, &before.rule_ids),
            (&mut anchor.evidence_fields, &before.evidence_fields),
        ] {
            known.extend(more.iter().cloned());
            known.sort();
            known.dedup();
        }
    }
    *anchors = canonicalize_timeline_anchors(std::mem::take(anchors));
    true
}

/// Adds the occurrences of the detection that `event` took over, and says of each
/// what its anchor says.
fn add_occurrences<'a>(
    occurrences: &mut Vec<ProjectedOccurrence>,
    before: impl Iterator<Item = &'a ProjectedOccurrence>,
    event: &Event,
    places: &[usize],
) {
    for before in before {
        let place = before.timeline_index.and_then(|at| places.get(at).copied());
        if place.is_some()
            && occurrences
                .iter()
                .all(|known| known.timeline_index != place)
        {
            occurrences.push(ProjectedOccurrence {
                observation_id: before.observation_id.clone(),
                finding_index: before.finding_index,
                session_id: before.session_id.clone(),
                timeline_index: place,
                occurred_at: before.occurred_at.clone(),
                rule_ids: Vec::new(),
                categories: Vec::new(),
                evidence_fields: Vec::new(),
            });
        }
    }
    for occurrence in occurrences {
        let mut anchors = event.timeline_anchors.iter();
        let anchor = anchors.find(|anchor| Some(anchor.entry_index) == occurrence.timeline_index);
        if let Some(anchor) = anchor {
            occurrence.rule_ids.clone_from(&anchor.rule_ids);
            occurrence.categories.clone_from(&anchor.categories);
            occurrence
                .evidence_fields
                .clone_from(&anchor.evidence_fields);
        }
    }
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

/// `result` with the detections in `found`, and with the ordinary actions of their
/// sessions. Nothing else changes: what process chains there are, and what is said of
/// the source, comes from the selected rows.
pub(super) fn joined(mut result: SourceResult, found: Vec<Found>) -> SourceResult {
    let whole = has_all_actions(&result.omissions);
    let identities = Identities::of(&result, &found);
    for found in found {
        let LookedBack {
            event,
            matches,
            replaces,
            ..
        } = found.looked_back;
        let mut events = result.events.iter();
        let place = replaces.and_then(|id| events.position(|event| event.event_id == id));
        let known = &mut result.detection_matches;
        let place = match place {
            Some(place) => {
                let before = std::mem::replace(&mut result.events[place], event);
                known.retain(|matches| matches.event_id != before.event_id);
                let shown_before = &mut result.occurrences;
                shown_before.retain(|occurrence| occurrence.finding_index != place);
                let omitted = &mut result.omissions.evidence_matches;
                *omitted = omitted.saturating_sub(omitted_matches(&before));
                place
            }
            None => {
                result.events.push(event);
                result.events.len() - 1
            }
        };
        known.push(matches);
        result.omissions.evidence_matches += found.omitted;
        let occurrences = found.occurrences.into_iter();
        result.occurrences.extend(occurrences.map(|mut occurrence| {
            occurrence.finding_index = place;
            occurrence
        }));
        if let Some(actions) = found.actions.filter(|_| whole) {
            let actions = actions.into_iter().map(|action| {
                let event = action.session_event_index().map(|_| place);
                let identity = identities.of_action(&action);
                as_reported(action, event, identity)
            });
            add_actions(&mut result.action_findings, actions.collect());
        }
    }
    let order = |occurrence: &ProjectedOccurrence| {
        let timeline = occurrence.timeline_index;
        (occurrence.finding_index, timeline.is_none(), timeline)
    };
    result.occurrences.sort_by(|a, b| {
        let ids = || a.observation_id.cmp(&b.observation_id);
        order(a).cmp(&order(b)).then_with(ids)
    });
    result
}

/// The matches that a detection says it does not show: each has two items.
fn omitted_matches(event: &Event) -> usize {
    let items = event.evidence.iter();
    let items = items.filter(|item| item.field == EVIDENCE_OMITTED_FIELD);
    let counts = items.filter_map(|item| item.redacted_value.parse::<usize>().ok());
    counts.sum::<usize>() / 2
}

/// The replay identities of what a scan reports. A session evaluated by itself does
/// not know the calls of the others.
struct Identities {
    /// What the source as a whole says of each selected call with an action.
    selected: BTreeMap<String, Option<ReplayIdentity>>,
    /// The earlier calls, and how many actions have each identity.
    earlier: BTreeSet<String>,
    counts: BTreeMap<String, usize>,
}

impl Identities {
    fn of(result: &SourceResult, found: &[Found]) -> Self {
        let mut identities = Self {
            selected: BTreeMap::new(),
            earlier: found
                .iter()
                .flat_map(|found| found.earlier.clone())
                .collect(),
            counts: BTreeMap::new(),
        };
        let mut count = |identity: Option<&ReplayIdentity>| {
            if let Some(identity) = identity {
                let count = identities.counts.entry(identity.as_str().to_owned());
                *count.or_default() += 1;
            }
        };
        for action in &result.action_findings {
            count(action.replay_identity());
        }
        for action in found.iter().filter_map(|found| found.actions.as_ref()) {
            let earlier = action.iter();
            let earlier =
                earlier.filter(|action| identities.earlier.contains(action.observation_id()));
            earlier.for_each(|action| count(action.replay_identity()));
        }
        let selected = result.action_findings.iter();
        let selected = selected.filter(|action| action.detector_kind() != PROCESS_CHAIN);
        identities.selected = selected
            .map(|action| {
                let identity = action.replay_identity().cloned();
                (action.observation_id().to_owned(), identity)
            })
            .collect();
        identities
    }

    /// The one that `action`, of a session evaluated by itself, is reported with.
    fn of_action(&self, action: &ActionFinding) -> Option<ReplayIdentity> {
        if !self.earlier.contains(action.observation_id()) {
            return self.selected.get(action.observation_id()).cloned()?;
        }
        let identity = action.replay_identity()?;
        (self.counts.get(identity.as_str()) == Some(&1)).then(|| identity.clone())
    }
}

/// The detector of an action that no ordinary rule found.
const PROCESS_CHAIN: &str = "process_chain";

/// Puts the ordinary actions of a session in the place of those it has. A call keeps
/// the one it has where the other does not say everything of it.
fn add_actions(actions: &mut Vec<ActionFinding>, mut session: Vec<ActionFinding>) {
    let key = |action: &ActionFinding| {
        let detector = action.detector_kind().to_owned();
        (action.observation_id().to_owned(), detector)
    };
    let others = session.iter().map(|action| (key(action), action));
    let others = others.collect::<BTreeMap<_, _>>();
    let mut place = None;
    let mut kept = BTreeSet::new();
    let mut said = BTreeSet::new();
    for (at, action) in actions.iter().enumerate() {
        let key = key(action);
        if let Some(other) = others.get(&key) {
            let rules = other.rule_ids();
            if action.rule_ids().iter().all(|rule| rules.contains(rule)) {
                place.get_or_insert(at);
                said.insert(key);
            } else {
                kept.insert(key);
            }
        }
    }
    let place = place.unwrap_or(actions.len());
    actions.retain(|action| !said.contains(&key(action)));
    session.retain(|action| !kept.contains(&key(action)));
    actions.splice(place..place, session);
}
