//! Process-chain evaluation over canonical Tool evidence.
//!
//! Parsed command relationships stay private matcher working state. This
//! module never constructs canonical Process observations.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sha2::Digest;
use telltale_rules::process_chain::{
    CompiledCorrelationRule, CompiledProcessChainRules, ProcessChainContext, ProcessChainDetection,
    ProcessObservation,
};
use telltale_schema::observation::{
    CanonicalObservationV2, FactProvenance, JsonValue, ObservationBody, ObservationStage,
    canonical_identity_json,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::classification::finding_kind_for_detection_class;
use super::event3::{MAX_SHOWN_VARIANTS, ProcessProjection, ProcessResultKey, process_result_key};
use super::retention::{Group, Level, Weight};
use super::session::{ProcessingError, RetentionBudget};
use super::{
    Confidence, CorrelationScope, DetectionError, DetectorIdentity, DetectorKind, DetectorResult,
    EvaluationStatus, FindingKind, FindingMetadata, Severity,
};
use crate::process_chain_session::{
    Attempt, CommandDigest, CorrelationDecision, ProcessChainOccurrenceId,
    ProcessChainSessionCandidate, ProcessChainSessionConfig, try_evaluate_process_chain_session,
};

const ELIGIBLE_TOOL_STAGES: [ObservationStage; 4] = [
    ObservationStage::ToolProposed,
    ObservationStage::ToolRequested,
    ObservationStage::ToolExecutionStarted,
    ObservationStage::ToolExecutionCompleted,
];

/// Evaluates command-bearing canonical Tool evidence without source access,
/// lifecycle suppression, correlation, or Event projection.
pub(crate) fn evaluate_tool_process_chains(
    rules: &CompiledProcessChainRules,
    observation: &CanonicalObservationV2,
    context: &ProcessChainContext,
) -> Result<Vec<DetectorResult>, DetectionError> {
    let mut budget = RetentionBudget::new();
    let matches = evaluate_tool_process_chain_matches(
        rules,
        observation,
        context,
        0,
        None,
        false,
        &mut budget,
    )?;
    Ok(normalize_atomic_results(
        matches.iter().filter_map(|(_, shown)| shown.as_deref()),
    ))
}

/// What session semantics and selection read of one match. Every match of a
/// source keeps this, and those that are shown a [`ShownMatch`] beside it.
#[derive(Clone)]
pub(crate) struct WorkingMatch {
    kind: Arc<MatchKind>,
    occurred_at: Option<OffsetDateTime>,
    observation: usize,
    /// Its place among the matches of its observation.
    place: usize,
    /// The command of the observation it matched, by its place.
    command: usize,
    /// Equal matches of the observation after it that are only counted.
    more: usize,
    /// The observation with a result of its call that reports no error, where that
    /// counts.
    finished: Option<u32>,
}

/// What the matches of a command that a session repeats have in common.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct MatchKind {
    rule_id: Arc<str>,
    category: Arc<str>,
    child: Arc<str>,
    dedupe_key: Arc<str>,
    entity: Option<Arc<str>>,
    severity: Severity,
    score: u64,
    /// The commands of its call, where only a finished call uses a match up.
    call: Option<CommandDigest>,
}

impl WorkingMatch {
    /// Notes which observation has a result of its call that reports no error.
    pub(crate) fn finish(&mut self, at: Option<usize>) {
        self.finished = at.and_then(|at| u32::try_from(at).ok());
    }

    /// The place of its observation, and its own among the observation's.
    pub(crate) fn places(&self) -> (usize, usize) {
        (self.observation, self.place)
    }

    pub(crate) fn moved_to(mut self, observation: usize) -> Self {
        self.observation = observation;
        self
    }
}

/// What is reported of one match.
#[derive(Clone)]
pub(crate) struct ShownMatch {
    result: DetectorResult,
    projection: ProcessProjection,
}

impl ShownMatch {
    /// What it takes, about: itself, its longer texts, and some twenty short ones.
    pub(crate) fn bytes(&self) -> usize {
        size_of::<Self>() + 2 * self.projection.text_bytes() + 768
    }

    /// The same match in an observation at another place of its session.
    pub(crate) fn moved_to(mut self, observation: usize) -> Self {
        self.projection.move_to(observation);
        self
    }
}

/// How a scan with these options reads the chains of a session.
pub(crate) fn session_config(
    config: &crate::process_chain::ProcessChainConfig,
    detailed: Option<&super::DetailedEvaluationOptions>,
) -> ProcessChainSessionConfig {
    ProcessChainSessionConfig {
        suppression_window: config.suppression_window,
        max_correlations_per_rule_entity: config.max_correlations_per_rule_entity,
        max_correlation_risk_per_entity: config.max_correlation_risk_per_entity,
        chains_need_results: detailed.is_some_and(|options| options.chains_need_results),
    }
}

/// Commands in a row with equal matches that session semantics can tell apart: a
/// sequence takes at most one step from each, from as many starts as it may
/// report.
fn copies_read(rules: &CompiledProcessChainRules, config: &ProcessChainSessionConfig) -> usize {
    let steps = rules.correlations().iter().map(|rule| rule.steps.len());
    steps
        .max()
        .unwrap_or_default()
        .saturating_add(config.max_correlations_per_rule_entity)
        .max(1)
}

/// The matches of one observation in matcher order. `wanted` names the places to
/// report; without it all are, as long as the source stays within its bounds.
fn evaluate_tool_process_chain_matches(
    rules: &CompiledProcessChainRules,
    observation: &CanonicalObservationV2,
    context: &ProcessChainContext,
    observation_index: usize,
    wanted: Option<&BTreeSet<usize>>,
    needs_results: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<ChainMatch>, DetectionError> {
    let mut matches = Vec::new();
    let commands = command_candidates(observation);
    if commands.is_empty() {
        // Nothing of it is read.
        return Ok(matches);
    }
    budget
        .charge(observation.retained_byte_len().saturating_mul(4))
        .map_err(|_| DetectionError::InvalidBounds)?;
    for command in commands {
        budget
            .charge(command.len().saturating_mul(64))
            .map_err(|_| DetectionError::InvalidBounds)?;
    }
    let call = needs_results.then(|| {
        let mut digest = sha2::Sha256::new();
        for command in command_candidates(observation) {
            digest.update((command.len() as u64).to_le_bytes());
            digest.update(command.as_bytes());
        }
        digest.finalize().into()
    });
    let mut place = 0;
    let inputs = command_derived_process_matcher_inputs(observation);
    for (command, process_input) in inputs.into_iter().enumerate() {
        for detection in rules
            .try_evaluate_with_context(&process_input, context, &mut |bytes| budget.charge(bytes))
            .map_err(|_| DetectionError::InvalidBounds)?
        {
            let at = place;
            place += 1;
            if wanted.is_some_and(|wanted| !wanted.contains(&at)) {
                continue;
            }
            let result = normalize_match(&detection, observation)?;
            let working = WorkingMatch {
                kind: Arc::new(MatchKind {
                    rule_id: result.detector().id().into(),
                    category: result.category().into(),
                    child: process_input.child.normalized_name().into(),
                    dedupe_key: result
                        .dedupe_key()
                        .ok_or(DetectionError::RuntimeEvaluation)?
                        .into(),
                    entity: result.session_id().map(Arc::from),
                    severity: result.severity(),
                    score: u64::from(result.risk_points().unwrap_or(0)),
                    call,
                }),
                occurred_at: occurred_at(observation),
                observation: observation_index,
                place: at,
                command,
                more: 0,
                finished: None,
            };
            let shown = if wanted.is_none() && budget.chains_limited() {
                None
            } else {
                let projection = ProcessProjection::atomic(
                    &process_input,
                    &detection,
                    observation,
                    observation_index,
                    budget,
                );
                match projection {
                    Ok(projection) => Some(Box::new(ShownMatch { result, projection })),
                    // What the source shows is selected once all of it is read.
                    Err(_) if wanted.is_none() && budget.chains_limited() => None,
                    Err(error) => return Err(error),
                }
            };
            matches.push((working, shown));
        }
    }
    Ok(matches)
}

/// What is reported of the `wanted` matches of one observation, by their place.
pub(crate) fn shown_matches(
    rules: &CompiledProcessChainRules,
    observation: &CanonicalObservationV2,
    context: &ProcessChainContext,
    observation_index: usize,
    wanted: &BTreeSet<usize>,
    budget: &mut RetentionBudget,
) -> Result<Vec<(usize, ShownMatch)>, ProcessingError> {
    let matches = evaluate_tool_process_chain_matches(
        rules,
        observation,
        context,
        observation_index,
        Some(wanted),
        false,
        budget,
    )
    .map_err(processing_error)?;
    Ok(matches
        .into_iter()
        .filter_map(|(working, shown)| Some((working.place, *shown?)))
        .collect())
}

/// Shares equal kinds, and only counts the matches of an observation that repeat
/// those of the commands before them more often than session semantics can tell.
#[derive(Default)]
struct Kinds(BTreeSet<Arc<MatchKind>>);

impl Kinds {
    fn share(&mut self, kind: &mut Arc<MatchKind>) {
        match self.0.get(kind) {
            Some(known) => *kind = Arc::clone(known),
            None => _ = self.0.insert(Arc::clone(kind)),
        }
    }

    fn compact(&mut self, matches: Vec<ChainMatch>, copies: usize) -> Vec<ChainMatch> {
        let mut kept = Vec::<ChainMatch>::new();
        let mut matches = matches.into_iter().peekable();
        // The matches of the last command kept, and how many in a row had them.
        let (mut last, mut row) = (0..0, 0);
        while let Some(command) = matches.peek().map(|(matched, _)| matched.command) {
            let first = kept.len();
            while let Some((mut working, shown)) =
                matches.next_if(|(matched, _)| matched.command == command)
            {
                self.share(&mut working.kind);
                kept.push((working, shown));
            }
            let equal = kept[last.clone()]
                .iter()
                .map(|(matched, _)| &matched.kind)
                .eq(kept[first..].iter().map(|(matched, _)| &matched.kind));
            row = if equal { row + 1 } else { 1 };
            if row > copies {
                for (matched, _) in &mut kept[last.clone()] {
                    matched.more += 1;
                }
                kept.truncate(first);
            } else {
                last = first..kept.len();
            }
        }
        kept
    }
}

/// Reads the process-chain matches of one observation after another.
pub(crate) struct MatchReader<'r> {
    rules: &'r CompiledProcessChainRules,
    context: &'r ProcessChainContext,
    copies: usize,
    needs_results: bool,
    kinds: Kinds,
}

impl<'r> MatchReader<'r> {
    pub(crate) fn new(
        rules: &'r CompiledProcessChainRules,
        context: &'r ProcessChainContext,
        config: &ProcessChainSessionConfig,
    ) -> Self {
        Self {
            rules,
            context,
            copies: copies_read(rules, config),
            needs_results: config.chains_need_results,
            kinds: Kinds::default(),
        }
    }

    /// Whether the observation has a command, without which it costs nothing.
    pub(crate) fn reads(observation: &CanonicalObservationV2) -> bool {
        !command_candidates(observation).is_empty()
    }

    /// The matches of the observation at `index`, or `None` when the source has
    /// no work or room left for them.
    pub(crate) fn read(
        &mut self,
        observation: &CanonicalObservationV2,
        index: usize,
        budget: &mut RetentionBudget,
    ) -> Result<Option<Vec<ChainMatch>>, DetectionError> {
        let found = budget
            .observation(|budget| {
                evaluate_tool_process_chain_matches(
                    self.rules,
                    observation,
                    self.context,
                    index,
                    None,
                    self.needs_results,
                    budget,
                )
                .map_err(processing_error)
            })
            .map_err(detection_error)?;
        let found = found.map(|found| {
            if budget.chains_limited() {
                self.kinds.compact(found, self.copies)
            } else {
                found
            }
        });
        Ok(found.filter(|found| budget.count_chain_matches(found.len())))
    }
}

/// A match, with what is reported of it when that was built.
/// Sources over their bounds hold millions of matches, few of which are shown.
pub(crate) type ChainMatch = (WorkingMatch, Option<Box<ShownMatch>>);

fn normalize_atomic_results<'a>(
    matches: impl IntoIterator<Item = &'a ShownMatch>,
) -> Vec<DetectorResult> {
    let mut results = matches
        .into_iter()
        .map(|matched| matched.result.clone())
        .collect::<Vec<_>>();
    // Outward atomic presentation is detector-ordered and duplicate-free.
    // Private session semantics use the untouched parser-ordered matches.
    results.sort_by(|left, right| {
        left.detector()
            .id()
            .cmp(right.detector().id())
            .then_with(|| left.observation_ids().cmp(right.observation_ids()))
            .then_with(|| left.dedupe_key().cmp(&right.dedupe_key()))
    });
    results.dedup_by(|left, right| {
        left.detector().id() == right.detector().id()
            && left.observation_ids() == right.observation_ids()
            && left.dedupe_key() == right.dedupe_key()
    });
    results
}

/// One result of a session: an outward atomic occurrence with its matcher
/// variants, or a correlation.
#[derive(Clone)]
struct ChainResult {
    source: ResultSource,
    /// The lowest level a source that shows less shows it at.
    level: Level,
    /// See [`super::ActionFinding::repeated_chain_points`].
    repeated: bool,
}

#[derive(Clone)]
enum ResultSource {
    /// The retained matches of the occurrence.
    Atomic(Vec<usize>),
    /// The correlation's index.
    Correlation(usize),
}

/// The process chains of one session, decided from every match.
#[derive(Clone, Default)]
struct SessionChains {
    /// Chronological, then in caller order.
    matches: Vec<WorkingMatch>,
    repeat_counts: BTreeMap<usize, u64>,
    correlations: Vec<CorrelationDecision>,
    /// Atomic results by first match, then correlations.
    results: Vec<ChainResult>,
    /// Test observable for suppression semantics; production does not read it.
    #[cfg(test)]
    suppressed_count: usize,
}

impl SessionChains {
    fn new(
        rules: &CompiledProcessChainRules,
        matches: Vec<WorkingMatch>,
        config: &ProcessChainSessionConfig,
        budget: &mut RetentionBudget,
    ) -> Result<Self, ProcessingError> {
        let mut occurrence_ids = BTreeMap::new();
        let candidates = matches
            .iter()
            .map(|matched| {
                let kind = &matched.kind;
                budget.charge(
                    kind.rule_id
                        .len()
                        .saturating_add(kind.category.len())
                        .saturating_add(kind.child.len())
                        .saturating_add(kind.dedupe_key.len()),
                )?;
                let next = occurrence_ids.len();
                let occurrence = *occurrence_ids
                    .entry((matched.observation, &kind.rule_id, &kind.dedupe_key))
                    .or_insert(next);
                Ok(ProcessChainSessionCandidate {
                    occurrence_id: ProcessChainOccurrenceId::new(occurrence),
                    rule_id: Arc::clone(&kind.rule_id),
                    category: Arc::clone(&kind.category),
                    child: Arc::clone(&kind.child),
                    dedupe_key: Arc::clone(&kind.dedupe_key),
                    entity: kind.entity.clone(),
                    occurred_at: matched.occurred_at,
                    attempt: kind.call.map(|command| Attempt {
                        command,
                        at: matched.observation,
                        finished: matched.finished.map(|at| at as usize),
                    }),
                })
            })
            .collect::<Result<Vec<_>, ProcessingError>>()?;
        let semantics =
            try_evaluate_process_chain_session(&candidates, rules, config, &mut |bytes| {
                budget.charge(bytes)
            })?;
        let mut occurrences = BTreeMap::<ProcessChainOccurrenceId, usize>::new();
        let mut results = Vec::<ChainResult>::new();
        for index in semantics.suppression.retained {
            let at = *occurrences
                .entry(candidates[index].occurrence_id)
                .or_insert(results.len());
            match results.get_mut(at) {
                Some(ChainResult {
                    source: ResultSource::Atomic(matches),
                    ..
                }) => matches.push(index),
                _ => results.push(ChainResult {
                    source: ResultSource::Atomic(vec![index]),
                    level: Level::LOWEST,
                    repeated: semantics.suppression.repeated.contains(&index),
                }),
            }
        }
        let mut seen = BTreeSet::new();
        for (index, decision) in semantics.correlations.iter().enumerate() {
            let observations = decision
                .candidate_indexes
                .iter()
                .map(|index| matches[*index].observation)
                .collect::<Vec<_>>();
            let entity = decision
                .candidate_indexes
                .first()
                .and_then(|index| matches[*index].kind.entity.as_deref());
            if seen.insert((decision.rule_index, entity, observations)) {
                results.push(ChainResult {
                    source: ResultSource::Correlation(index),
                    level: Level::LOWEST,
                    repeated: decision.repeated,
                });
            }
        }
        rank(rules, &matches, &semantics.correlations, &mut results)?;
        drop(candidates);
        Ok(Self {
            matches,
            repeat_counts: semantics.suppression.repeat_counts,
            correlations: semantics.correlations,
            results,
            #[cfg(test)]
            suppressed_count: semantics.suppression.suppressed_count,
        })
    }

    /// The matches whose [`ShownMatch`] the results up to `level` are built from,
    /// by observation: the variants shown of each occurrence, and the matches of
    /// the correlations.
    fn wanted(&self, level: Level) -> BTreeMap<usize, BTreeSet<usize>> {
        let mut wanted = BTreeMap::<usize, BTreeSet<usize>>::new();
        for result in self.results.iter().filter(|result| result.level <= level) {
            let matches = match &result.source {
                ResultSource::Atomic(matches) => {
                    &matches[..matches.len().min(MAX_SHOWN_VARIANTS + 1)]
                }
                ResultSource::Correlation(index) => &self.correlations[*index].candidate_indexes,
            };
            for index in matches {
                let matched = &self.matches[*index];
                wanted
                    .entry(matched.observation)
                    .or_default()
                    .insert(matched.place);
            }
        }
        wanted
    }

    /// The results up to `level`, or all of them, for which `shown` holds what is
    /// reported of their matches.
    fn assemble(
        &self,
        rules: &CompiledProcessChainRules,
        shown: &[Option<Box<ShownMatch>>],
        level: Option<Level>,
        session_id: Option<&str>,
        budget: &mut RetentionBudget,
    ) -> Result<ShownChains, DetectionError> {
        let mut output = ShownChains::default();
        let kept = |result: &&ChainResult| level.is_none_or(|level| result.level <= level);
        let mut atomic = Vec::new();
        let mut levels = BTreeMap::new();
        for result in self.results.iter().filter(kept) {
            let ResultSource::Atomic(matches) = &result.source else {
                continue;
            };
            let Some(first) = shown[matches[0]].as_deref() else {
                continue;
            };
            let key = process_result_key(&first.result);
            first.projection.consume_clone_budget(budget)?;
            let mut projection = first.projection.clone();
            let mut left_out = self.matches[matches[0]].more;
            for index in &matches[1..] {
                left_out += self.matches[*index].more;
                match shown[*index].as_ref() {
                    Some(variant) if level.is_none() || projection.has_room_for_variants() => {
                        projection.retain_variant(&variant.projection, budget)?;
                    }
                    _ => left_out += 1,
                }
            }
            projection.omitted_variants = left_out;
            projection.repeat_count = self.repeat_counts.get(&matches[0]).copied();
            atomic.push(first);
            levels.insert(key.clone(), (result.level, result.repeated));
            output.projection.insert(key, projection);
        }
        output.results = normalize_atomic_results(atomic);
        (output.levels, output.repeated) = output
            .results
            .iter()
            .map(|result| levels[&process_result_key(result)])
            .unzip();
        for result in self.results.iter().filter(kept) {
            let ResultSource::Correlation(index) = &result.source else {
                continue;
            };
            let decision = &self.correlations[*index];
            let rule = &rules.correlations()[decision.rule_index];
            let Some(matched) = decision
                .candidate_indexes
                .iter()
                .map(|index| Some((&self.matches[*index], shown[*index].as_deref()?)))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            let supporting = matched
                .iter()
                .map(|(_, shown)| (process_result_key(&shown.result), &shown.projection))
                .collect::<Vec<_>>();
            // Its steps are events of their own.
            if !supporting
                .iter()
                .all(|(key, _)| output.projection.contains_key(key))
            {
                continue;
            }
            let correlation = correlation_result(
                rule,
                &matched,
                session_id,
                decision.effective_score,
                decision.risk_capped,
            )?;
            output.projection.insert(
                process_result_key(&correlation),
                ProcessProjection::correlation(rule, &supporting, decision.risk_capped, budget)?,
            );
            output.results.push(correlation);
            output.levels.push(result.level);
            output.repeated.push(result.repeated);
        }
        Ok(output)
    }
}

/// Decides at which level each result is shown. A rule keeps its matches from
/// both ends, those with the most severe first. A correlation is as important as
/// it and its steps are, and its steps are always shown with it. The most
/// important result of the session is shown at every level.
fn rank(
    rules: &CompiledProcessChainRules,
    matches: &[WorkingMatch],
    correlations: &[CorrelationDecision],
    results: &mut [ChainResult],
) -> Result<(), ProcessingError> {
    let mut occurrence_of = BTreeMap::new();
    let mut weights = Vec::with_capacity(results.len());
    let mut groups = BTreeMap::<_, Vec<usize>>::new();
    for (at, result) in results.iter().enumerate() {
        let (group, weight) = match &result.source {
            ResultSource::Atomic(variants) => {
                occurrence_of.extend(variants.iter().map(|index| (*index, at)));
                // Its variants are of one rule, which gives severity and score.
                let first = &matches[variants[0]].kind;
                let weight = Weight::new(first.severity, first.score);
                ((false, first.rule_id.as_ref()), weight)
            }
            ResultSource::Correlation(index) => {
                let decision = &correlations[*index];
                let rule = &rules.correlations()[decision.rule_index];
                let severity = if decision.risk_capped {
                    Severity::Informational
                } else {
                    severity(&rule.severity).map_err(processing_error)?
                };
                // As severe as the most severe of it and its steps, with the scores
                // of all of them.
                let steps = decision
                    .candidate_indexes
                    .iter()
                    .map(|at| &matches[*at].kind);
                let (severity, score) = steps.fold(
                    (severity, decision.effective_score),
                    |(most, total), step| {
                        (most.max(step.severity), total.saturating_add(step.score))
                    },
                );
                let weight = Weight::new(severity, score);
                ((true, rule.id.as_str()), weight)
            }
        };
        weights.push(weight);
        groups.entry((group, weight)).or_default().push(at);
    }
    for ((_, weight), places) in groups {
        let group = Group {
            weight,
            matches: places.len(),
            ..Group::default()
        };
        for (place, at) in places.into_iter().enumerate() {
            results[at].level = group.level_of(place);
        }
    }
    // Of equal ones the first: a single match before a correlation, then by the
    // session's order of time, source sequence and place in the record. Readers
    // give every observation these, so arrival order does not matter.
    let best = (0..results.len()).max_by_key(|at| (weights[*at], std::cmp::Reverse(*at)));
    if let Some(best) = best {
        results[best].level = Level::LOWEST;
    }
    for at in 0..results.len() {
        let ResultSource::Correlation(index) = results[at].source else {
            continue;
        };
        let level = results[at].level;
        for step in &correlations[index].candidate_indexes {
            if let Some(step) = occurrence_of.get(step) {
                results[*step].level = results[*step].level.min(level);
            }
        }
    }
    Ok(())
}

/// Results with their projection, each at the level it is shown at.
#[derive(Clone, Default)]
struct ShownChains {
    results: Vec<DetectorResult>,
    levels: Vec<Level>,
    repeated: Vec<bool>,
    projection: BTreeMap<ProcessResultKey, ProcessProjection>,
}

/// The results actions are reported from, and which of them are repeats.
#[derive(Clone, Copy)]
pub(crate) struct ReportedChains<'c> {
    pub(crate) results: &'c [DetectorResult],
    pub(crate) repeated: &'c [bool],
}

/// Gives what is reported of the wanted matches of an observation; see
/// [`shown_matches`].
pub(crate) type ReadShown<'r> = dyn FnMut(
        usize,
        &BTreeSet<usize>,
        &mut RetentionBudget,
    ) -> Result<Vec<(usize, ShownMatch)>, ProcessingError>
    + 'r;

/// Private session result retained by the caller-defined evaluator. Repeat
/// counts belong to the Event3 projection rather than the common
/// DetectorResult/Signal/Finding types.
#[derive(Clone, Default)]
pub(crate) struct ProcessChainSessionEvaluation {
    shown: ShownChains,
    /// The results actions are reported from, when imported observations leave
    /// some of them out.
    detailed: Option<ShownChains>,
    chains: SessionChains,
    detailed_chains: Option<SessionChains>,
    /// The observations not read, or whose chains were not, because the source
    /// ran out of work.
    unevaluated: Vec<usize>,
}

impl ProcessChainSessionEvaluation {
    pub(crate) fn results(&self) -> &[DetectorResult] {
        &self.shown.results
    }
    /// The results shown up to `level`, or all of them, with their projection.
    pub(crate) fn projections(
        &self,
        level: Option<Level>,
    ) -> impl Iterator<Item = (&DetectorResult, Option<&ProcessProjection>)> {
        self.shown
            .results
            .iter()
            .zip(&self.shown.levels)
            .filter(move |(_, shown)| level.is_none_or(|level| **shown <= level))
            .map(|(result, _)| {
                (
                    result,
                    self.shown.projection.get(&process_result_key(result)),
                )
            })
    }
    /// The levels of every result, shown or not.
    pub(crate) fn levels(&self) -> impl Iterator<Item = Level> {
        self.chains.results.iter().map(|result| result.level)
    }
    /// The levels of every result actions are reported from.
    pub(crate) fn detailed_levels(&self) -> impl Iterator<Item = Level> {
        let chains = self.detailed_chains.as_ref().unwrap_or(&self.chains);
        chains.results.iter().map(|result| result.level)
    }
    pub(crate) fn unevaluated(&self) -> &[usize] {
        &self.unevaluated
    }
    pub(crate) fn detailed_results(&self) -> ReportedChains<'_> {
        let shown = self.detailed.as_ref().unwrap_or(&self.shown);
        ReportedChains {
            results: &shown.results,
            repeated: &shown.repeated,
        }
    }

    #[cfg(test)]
    pub(crate) fn suppressed_count(&self) -> usize {
        self.chains.suppressed_count
    }

    /// Builds what the session shows at the level of its source, and of its
    /// actions. `read` gives what is reported of an observation's matches, and
    /// `left` counts the observations that the source still has to read for this.
    pub(crate) fn select(
        &mut self,
        rules: &CompiledProcessChainRules,
        session_id: Option<&str>,
        read: &mut ReadShown<'_>,
        [level, detailed]: [Level; 2],
        left: &mut usize,
        budget: &mut RetentionBudget,
    ) -> Result<(), DetectionError> {
        self.shown = ShownChains::default();
        self.detailed = None;
        let mut build = |chains: &SessionChains, level: Level| {
            let mut shown = BTreeMap::new();
            for (index, wanted) in chains.wanted(level) {
                let found = budget
                    .reporting(1, *left, |budget| read(index, &wanted, budget))
                    .map_err(detection_error)?;
                *left = left.saturating_sub(1);
                let found = found.into_iter().flatten();
                shown.extend(found.map(|(place, shown)| ((index, place), Box::new(shown))));
            }
            let shown = chains
                .matches
                .iter()
                .map(|matched| shown.remove(&(matched.observation, matched.place)))
                .collect::<Vec<_>>();
            chains.assemble(rules, &shown, Some(level), session_id, budget)
        };
        self.shown = build(&self.chains, level)?;
        self.detailed = self
            .detailed_chains
            .as_ref()
            .map(|chains| build(chains, detailed))
            .transpose()?;
        Ok(())
    }

    /// The matches [`Self::select`] reads, by observation.
    pub(crate) fn wanted(&self, [level, detailed]: [Level; 2]) -> BTreeMap<usize, BTreeSet<usize>> {
        let mut wanted = self.chains.wanted(level);
        for (observation, places) in self
            .detailed_chains
            .iter()
            .flat_map(|chains| chains.wanted(detailed))
        {
            wanted.entry(observation).or_default().extend(places);
        }
        wanted
    }

    /// A session of which these observations were not read.
    pub(crate) fn unread(unevaluated: Vec<usize>) -> Self {
        Self {
            unevaluated,
            ..Self::default()
        }
    }

    /// How many observations [`Self::select`] reads.
    pub(crate) fn selected(&self, [level, detailed]: [Level; 2]) -> usize {
        let chains = self.detailed_chains.as_ref();
        self.chains.wanted(level).len() + chains.map_or(0, |chains| chains.wanted(detailed).len())
    }
}

/// Evaluates a caller-grouped set of canonical Tool observations.  Source
/// discovery and session grouping remain caller responsibilities.
pub(crate) fn evaluate_tool_process_chain_session(
    rules: &CompiledProcessChainRules,
    observations: &[&CanonicalObservationV2],
    context: &ProcessChainContext,
    config: &ProcessChainSessionConfig,
) -> Result<ProcessChainSessionEvaluation, DetectionError> {
    let mut budget = RetentionBudget::new();
    evaluate_tool_process_chain_session_with_budget(
        rules,
        observations,
        context,
        config,
        &mut budget,
    )
}

pub(crate) fn evaluate_tool_process_chain_session_with_budget(
    rules: &CompiledProcessChainRules,
    observations: &[&CanonicalObservationV2],
    context: &ProcessChainContext,
    config: &ProcessChainSessionConfig,
    budget: &mut RetentionBudget,
) -> Result<ProcessChainSessionEvaluation, DetectionError> {
    evaluate_tool_process_chain_views(rules, observations, context, config, budget, false)
}

/// Decides the process chains of one session. What it shows of them is built as
/// long as the source stays within its bounds;
/// [`ProcessChainSessionEvaluation::select`] builds it otherwise.
pub(crate) fn evaluate_tool_process_chain_views(
    rules: &CompiledProcessChainRules,
    observations: &[&CanonicalObservationV2],
    context: &ProcessChainContext,
    config: &ProcessChainSessionConfig,
    budget: &mut RetentionBudget,
    detailed: bool,
) -> Result<ProcessChainSessionEvaluation, DetectionError> {
    let mut output = ProcessChainSessionEvaluation::default();
    let mut matches = Vec::new();
    let mut reader = MatchReader::new(rules, context, config);
    for (observation_index, observation) in observations.iter().enumerate() {
        match reader.read(observation, observation_index, budget)? {
            Some(found) => matches.extend(found),
            None => output.unevaluated.push(observation_index),
        }
    }
    if config.chains_need_results {
        let finished = super::actions::finished_calls(observations, budget)
            .map_err(|_| DetectionError::InvalidBounds)?;
        for (matched, _) in &mut matches {
            matched.finish(finished[matched.observation]);
        }
    }
    let imported = |matched: &WorkingMatch| {
        observations[matched.observation].source().ingestion_mode()
            == telltale_schema::observation::IngestionMode::Import
    };
    let imports = detailed
        && observations.iter().any(|o| {
            o.source().ingestion_mode() == telltale_schema::observation::IngestionMode::Import
        });
    let session_id = observations.first().and_then(|o| o.session_id());
    output.decide(
        rules,
        matches,
        imports.then_some(&imported),
        session_id.map(|id| id.value()),
        config,
        budget,
    )?;
    Ok(output)
}

impl ProcessChainSessionEvaluation {
    /// Decides the chains of a session from its matches, which come in session
    /// order. Without the matches `imported` names, actions are reported.
    pub(crate) fn decide(
        &mut self,
        rules: &CompiledProcessChainRules,
        mut matches: Vec<ChainMatch>,
        imported: Option<&dyn Fn(&WorkingMatch) -> bool>,
        session_id: Option<&str>,
        config: &ProcessChainSessionConfig,
        budget: &mut RetentionBudget,
    ) -> Result<(), DetectionError> {
        // Timed session semantics are chronological. `sort_by` is stable, so equal
        // occurred_at values retain caller order. Untimed matches remain atomic but
        // are placed after timed candidates and can never join timed semantics.
        matches.sort_by(
            |(left, _), (right, _)| match (left.occurred_at, right.occurred_at) {
                (Some(left), Some(right)) => left.cmp(&right),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            },
        );

        let unevaluated = &mut self.unevaluated;
        let mut finish = |mut matches: Vec<ChainMatch>| {
            let read = matches
                .iter()
                .map(|(matched, _)| matched.observation)
                .collect::<Vec<_>>();
            let shown = matches.iter_mut().map(|(_, shown)| shown.take());
            let shown = shown.collect::<Vec<_>>();
            // In place, as there may be millions.
            let matches = matches.into_iter().map(|(matched, _)| matched).collect();
            let finished = budget
                .linking(|budget| {
                    let chains = SessionChains::new(rules, matches, config, budget)?;
                    let shown = if budget.chains_limited() {
                        ShownChains::default()
                    } else {
                        match chains.assemble(rules, &shown, None, session_id, budget) {
                            Ok(shown) => shown,
                            Err(_) if budget.chains_limited() => ShownChains::default(),
                            Err(error) => return Err(processing_error(error)),
                        }
                    };
                    Ok((chains, shown))
                })
                .map_err(detection_error)?;
            // Chains that were not read are not claimed.
            if finished.is_none() {
                unevaluated.extend(read);
            }
            Ok::<_, DetectionError>(finished.unwrap_or_default())
        };
        let filtered = imported.map(|imported| {
            matches
                .iter()
                .filter(|(matched, _)| !imported(matched))
                .cloned()
                .collect::<Vec<_>>()
        });
        let (chains, shown) = finish(matches)?;
        let filtered = filtered.map(finish).transpose()?;
        (self.chains, self.shown) = (chains, shown);
        (self.detailed_chains, self.detailed) = filtered.unzip();
        Ok(())
    }
}

fn processing_error(error: DetectionError) -> ProcessingError {
    match error {
        DetectionError::InvalidBounds => ProcessingError::Bounds,
        _ => ProcessingError::Evaluation,
    }
}

fn detection_error(error: ProcessingError) -> DetectionError {
    match error {
        ProcessingError::Bounds => DetectionError::InvalidBounds,
        _ => DetectionError::RuntimeEvaluation,
    }
}

/// Adapts Tool command text to the existing matcher's input type. Returned
/// values are derived interpretation only, not canonical observations or
/// directly observed operating-system process facts.
fn command_derived_process_matcher_inputs(
    observation: &CanonicalObservationV2,
) -> Vec<ProcessObservation> {
    use crate::process_chain::observations_from_command_line;
    // A statement is the same one with or without the comment after it.
    fn statement(line: &str) -> &str {
        line.split(" #").next().unwrap_or(line).trim()
    }
    let mut inputs = Vec::new();
    for command in command_candidates(observation) {
        let mut found = observations_from_command_line(command);
        // That split takes a quote in a comment or a here-document for a real
        // one and hides what follows it. The shell reader's stages do not.
        let mut seen = found
            .iter()
            .filter_map(|input| input.child.command_line.as_deref())
            .map(|line| statement(line).to_owned())
            .collect::<BTreeSet<_>>();
        let shell = super::shell_text::read(command);
        let stages = shell.stages.iter().chain(&shell.inner_commands);
        let stages = stages.map(|stage| &shell.code[stage.clone()]);
        for stage in stages.chain(shell.decoded.iter().map(|(_, text)| text.as_str())) {
            for input in observations_from_command_line(stage) {
                let line = input.child.command_line.as_deref().unwrap_or_default();
                if seen.insert(statement(line).to_owned()) {
                    found.push(input);
                }
            }
        }
        inputs.append(&mut found);
    }
    inputs
}

fn command_candidates(observation: &CanonicalObservationV2) -> Vec<&str> {
    if !ELIGIBLE_TOOL_STAGES.contains(&observation.stage()) {
        return Vec::new();
    }
    let ObservationBody::Tool(tool) = observation.body() else {
        return Vec::new();
    };

    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();

    // A call whose declaration gives its arguments a role has no argument text
    // to read as a command line, and no command where its command member has one.
    let by_role = super::tool_arguments::reads_by_role(tool);
    let command_by_role = super::tool_arguments::command_member_has_role(tool);
    add_candidate(
        &mut seen,
        &mut candidates,
        observation
            .facets()
            .get("command.text")
            .filter(|_| !command_by_role)
            .and_then(|facet| match facet.value() {
                JsonValue::String(value) => Some(value.as_str()),
                _ => None,
            }),
    );
    let held = tool.operation().into_iter();
    for command in held.flat_map(super::tool_arguments::held_commands) {
        add_candidate(&mut seen, &mut candidates, Some(command));
    }
    add_candidate(
        &mut seen,
        &mut candidates,
        tool.searchable_arguments().filter(|_| {
            !by_role
                && observation
                    .fact_metadata()
                    .get("tool.searchable_arguments")
                    .is_some_and(|metadata| metadata.provenance() == FactProvenance::Reported)
        }),
    );
    add_candidate(
        &mut seen,
        &mut candidates,
        match tool.arguments() {
            Some(JsonValue::String(value)) if !by_role => Some(value.as_str()),
            _ => None,
        },
    );
    candidates
}

fn add_candidate<'a>(
    seen: &mut BTreeSet<&'a str>,
    candidates: &mut Vec<&'a str>,
    candidate: Option<&'a str>,
) {
    let Some(candidate) = candidate.filter(|value| !value.trim().is_empty()) else {
        return;
    };
    if seen.insert(candidate) {
        candidates.push(candidate);
    }
}

fn normalize_match(
    detection: &ProcessChainDetection,
    observation: &CanonicalObservationV2,
) -> Result<DetectorResult, DetectionError> {
    let detector = DetectorIdentity::new(DetectorKind::ProcessChain, &detection.rule_id)?
        .with_rule_version(1)?;
    let techniques = detection
        .mitre_attack_techniques
        .iter()
        .map(|value| normalize_attack_technique(value))
        .collect::<Result<Vec<_>, _>>()?;
    let metadata = FindingMetadata::new(
        finding_kind_for_detection_class(&detection.detection_class)?,
        &detection.rule_category,
        severity(&detection.severity)?,
    )?
    .with_risk_points(detection.score)?
    .with_confidence(confidence(&detection.confidence)?)
    .with_techniques(techniques)?
    .with_correlation_scope(CorrelationScope::Process)
    .with_dedupe_key(if detection.signal_type == "atomic" {
        atomic_dedupe_key(&detection.dedup_key)
    } else {
        detection.dedup_key.clone()
    })?;

    DetectorResult::evaluated(
        detector,
        EvaluationStatus::EvaluatedMatch,
        None,
        Some(observation),
        metadata,
        observation.capability_context().cloned(),
        Vec::new(),
    )?
    .with_match_surface("text")
}

fn occurred_at(observation: &CanonicalObservationV2) -> Option<OffsetDateTime> {
    observation
        .occurred_at()
        .and_then(|timestamp| OffsetDateTime::parse(timestamp.as_str(), &Rfc3339).ok())
}

fn atomic_dedupe_key(reported: &str) -> String {
    if super::types::bounded_opaque(reported, super::types::MAX_ID_BYTES).is_ok() {
        return reported.to_owned();
    }
    // Matcher keys can include a normalized executable basename containing
    // spaces. Preserve that identity without putting unsafe text in an opaque
    // detector key or dropping the source's otherwise valid findings.
    let mut digest = sha2::Sha256::new();
    digest.update(b"telltale:process-atomic-dedupe:v1\0");
    digest.update(reported.as_bytes());
    format!("process:sha256:{}", hex::encode(digest.finalize()))
}

fn correlation_result(
    rule: &CompiledCorrelationRule,
    matched: &[(&WorkingMatch, &ShownMatch)],
    session_id: Option<&str>,
    score: u64,
    risk_capped: bool,
) -> Result<DetectorResult, DetectionError> {
    let detector =
        DetectorIdentity::new(DetectorKind::ProcessChain, &rule.id)?.with_rule_version(1)?;
    let authored_severity = severity(&rule.severity)?;
    let effective_severity = if risk_capped {
        Severity::Informational
    } else {
        authored_severity
    };
    let techniques = rule
        .mitre_attack_techniques
        .iter()
        .map(|value| normalize_attack_technique(value))
        .collect::<Result<Vec<_>, _>>()?;
    let session_scope = matched
        .first()
        .and_then(|(_, shown)| shown.result.session_id())
        .ok_or(DetectionError::RuntimeEvaluation)?;
    let dedupe_key = correlation_dedupe_key(&rule.id, session_scope)?;
    let mut tags = vec!["process_chain", "correlation", rule.category.as_str()];
    if risk_capped {
        tags.push("risk_capped");
    }
    let mut metadata =
        FindingMetadata::new(FindingKind::Correlation, &rule.category, effective_severity)?
            .with_risk_points(score)?
            .with_confidence(confidence(&rule.confidence)?);
    metadata = metadata
        .with_techniques(techniques)?
        .with_tags(tags)?
        .with_correlation_scope(CorrelationScope::Sequence)
        .with_dedupe_key(&dedupe_key)?;

    if let Some(session_id) = session_id {
        metadata = metadata.with_reported_session(session_id);
    }
    let observation_ids = matched
        .iter()
        .flat_map(|(_, shown)| shown.result.observation_ids().iter().map(String::as_str))
        .collect::<Vec<_>>();
    if observation_ids.is_empty() {
        return Err(DetectionError::MissingObservationId);
    }
    DetectorResult::evaluated_with_observation_ids(
        detector,
        EvaluationStatus::EvaluatedMatch,
        None,
        super::types::cited_steps(observation_ids),
        metadata,
        None,
        Vec::new(),
    )
}

fn correlation_dedupe_key(rule_id: &str, session_scope: &str) -> Result<String, DetectionError> {
    let identity = JsonValue::Array(vec![
        JsonValue::string("telltale:process-correlation-dedupe"),
        JsonValue::Unsigned(1),
        JsonValue::string(rule_id),
        JsonValue::string(session_scope),
    ]);
    let bytes =
        canonical_identity_json(&identity).map_err(|_| DetectionError::RuntimeEvaluation)?;
    let digest = sha2::Sha256::digest(bytes);
    Ok(format!("correlation:sha256:{}", hex::encode(digest)))
}

fn severity(value: &str) -> Result<Severity, DetectionError> {
    Severity::parse(value).ok_or(DetectionError::InvalidMetadata)
}

fn confidence(value: &str) -> Result<Confidence, DetectionError> {
    match value {
        "low" => Ok(Confidence::Low),
        "medium" => Ok(Confidence::Medium),
        "high" => Ok(Confidence::High),
        _ => Err(DetectionError::InvalidMetadata),
    }
}

fn normalize_attack_technique(value: &str) -> Result<String, DetectionError> {
    let value = value.strip_prefix("attack:").unwrap_or(value);
    let bytes = value.as_bytes();
    let valid = (bytes.len() == 5 || bytes.len() == 9)
        && bytes[0] == b'T'
        && bytes[1..5].iter().all(u8::is_ascii_digit)
        && (bytes.len() == 5 || (bytes[5] == b'.' && bytes[6..9].iter().all(u8::is_ascii_digit)));
    if valid {
        Ok(format!("attack:{value}"))
    } else {
        Err(DetectionError::InvalidMetadata)
    }
}

#[cfg(test)]
mod tests;
