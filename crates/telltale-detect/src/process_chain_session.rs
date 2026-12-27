//! Pure process-chain session semantics for Detection v2.
//!
//! This module deliberately knows nothing about Event3, canonical observations,
//! or DetectorResult. The canonical adapter supplies the facts required to
//! suppress repeats and walk compiled correlations, then adapts the decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use telltale_rules::process_chain::CompiledProcessChainRules;
use time::{Duration, OffsetDateTime};

pub(crate) const DEFAULT_SUPPRESSION_WINDOW: Duration = Duration::hours(1);
pub(crate) const DEFAULT_MAX_CORRELATIONS_PER_RULE_ENTITY: usize = 1;
pub(crate) const DEFAULT_MAX_CORRELATION_RISK_PER_ENTITY: u64 = 150;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessChainSessionConfig {
    pub(crate) suppression_window: Duration,
    pub(crate) max_correlations_per_rule_entity: usize,
    pub(crate) max_correlation_risk_per_entity: u64,
    /// See [`crate::v2::DetailedEvaluationOptions::chains_need_results`].
    pub(crate) chains_need_results: bool,
}

impl Default for ProcessChainSessionConfig {
    fn default() -> Self {
        Self {
            suppression_window: DEFAULT_SUPPRESSION_WINDOW,
            max_correlations_per_rule_entity: DEFAULT_MAX_CORRELATIONS_PER_RULE_ENTITY,
            max_correlation_risk_per_entity: DEFAULT_MAX_CORRELATION_RISK_PER_ENTITY,
            chains_need_results: false,
        }
    }
}

/// Caller-assigned identity for one outward atomic occurrence. Multiple private
/// matcher variants may share it without making child context part of repeat
/// suppression identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProcessChainOccurrenceId(usize);

impl ProcessChainOccurrenceId {
    pub(crate) fn new(value: usize) -> Self {
        Self(value)
    }
}

/// A call that may not have run, where a host evaluates calls before they do. Only
/// one that finished uses up what it matched, and only for the same command: one
/// that was stopped is tried again, and a user who let one command run said nothing
/// about the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Attempt {
    pub(crate) command: CommandDigest,
    /// Its place in the session.
    pub(crate) at: usize,
    /// The place of a result that reports no error. Records of one call share it.
    pub(crate) finished: Option<usize>,
}

/// The matches of one kind that count as run, from where on they do.
struct Ran<T> {
    /// Of calls that have not finished yet, by where they do.
    waiting: BTreeMap<usize, (OffsetDateTime, T)>,
    over: BTreeMap<(OffsetDateTime, usize), T>,
}

impl<T> Default for Ran<T> {
    fn default() -> Self {
        Self {
            waiting: BTreeMap::new(),
            over: BTreeMap::new(),
        }
    }
}

impl<T> Ran<T> {
    /// The first one that a match at `time` repeats: of those within the window, one
    /// that finished before it, or that is of the same call. Matches come in session
    /// order, so each is moved and dropped once.
    fn before(
        &mut self,
        attempt: Option<Attempt>,
        time: OffsetDateTime,
        window: Duration,
    ) -> Option<&mut T> {
        let at = attempt.map_or(usize::MAX, |attempt| attempt.at);
        while let Some(first) = self.waiting.first_entry().filter(|it| *it.key() <= at) {
            let (from, (ran, what)) = first.remove_entry();
            self.over.insert((ran, from), what);
        }
        while let Some(first) = self.over.first_entry() {
            if time - first.key().0 <= window {
                break;
            }
            first.remove();
        }
        if let Some((_, what)) = self.over.iter_mut().next() {
            return Some(what);
        }
        let own = self.waiting.get_mut(&attempt?.finished?);
        own.filter(|(ran, _)| time - *ran <= window)
            .map(|(_, what)| what)
    }

    /// Adds a match that nothing is [`Self::before`], unless its call never finished.
    fn add(&mut self, attempt: Option<Attempt>, time: OffsetDateTime, what: T) {
        match attempt.map(|attempt| attempt.finished) {
            None => _ = self.over.insert((time, 0), what),
            Some(Some(from)) => _ = self.waiting.insert(from, (time, what)),
            Some(None) => {}
        }
    }
}

/// The SHA-256 of the commands of a call.
pub(crate) type CommandDigest = [u8; 32];

/// The detector-neutral facts needed by repeat/correlation semantics.
///
/// `entity` is already resolved by the caller.  An absent entity or timestamp
/// intentionally makes only the timed session operation ineligible; the
/// caller still retains the atomic detection.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProcessChainSessionCandidate {
    pub(crate) occurrence_id: ProcessChainOccurrenceId,
    pub(crate) rule_id: Arc<str>,
    pub(crate) category: Arc<str>,
    pub(crate) child: Arc<str>,
    pub(crate) dedupe_key: Arc<str>,
    pub(crate) entity: Option<Arc<str>>,
    pub(crate) occurred_at: Option<OffsetDateTime>,
    /// Without it the call counts as run.
    pub(crate) attempt: Option<Attempt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepeatSuppression {
    pub(crate) retained: Vec<usize>,
    pub(crate) repeat_counts: BTreeMap<usize, u64>,
    pub(crate) suppressed_count: usize,
    /// The retained candidates that only an [`Attempt`] keeps from being repeats.
    pub(crate) repeated: BTreeSet<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorrelationDecision {
    pub(crate) rule_index: usize,
    pub(crate) candidate_indexes: Vec<usize>,
    pub(crate) effective_score: u64,
    pub(crate) risk_capped: bool,
    /// Only an [`Attempt`] left the correlation to its last step.
    pub(crate) repeated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessChainSessionSemantics {
    pub(crate) suppression: RepeatSuppression,
    pub(crate) correlations: Vec<CorrelationDecision>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SuppressionKey {
    rule_id: Arc<str>,
    entity: Arc<str>,
    dedupe_key: Arc<str>,
    /// The command, of an [`Attempt`].
    command: Option<CommandDigest>,
}

/// Apply repeat suppression between atomic occurrences, retain every private
/// matcher variant associated with each retained occurrence, then evaluate
/// correlations over only those retained variants.
#[cfg(test)]
pub(crate) fn evaluate_process_chain_session(
    candidates: &[ProcessChainSessionCandidate],
    rules: &CompiledProcessChainRules,
    config: &ProcessChainSessionConfig,
) -> ProcessChainSessionSemantics {
    try_evaluate_process_chain_session(candidates, rules, config, &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible session charge")
}

pub(crate) fn try_evaluate_process_chain_session<E>(
    candidates: &[ProcessChainSessionCandidate],
    rules: &CompiledProcessChainRules,
    config: &ProcessChainSessionConfig,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<ProcessChainSessionSemantics, E> {
    let suppression = suppress_repeats(candidates, config.suppression_window, charge)?;
    let correlations = correlate_retained(
        candidates,
        &suppression.retained,
        rules,
        config.max_correlations_per_rule_entity,
        config.max_correlation_risk_per_entity,
        config.suppression_window,
        charge,
    )?;
    Ok(ProcessChainSessionSemantics {
        suppression,
        correlations,
    })
}

/// Apply repeat suppression between atomic occurrences.
fn suppress_repeats<E>(
    candidates: &[ProcessChainSessionCandidate],
    window: Duration,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<RepeatSuppression, E> {
    let mut anchors: BTreeMap<SuppressionKey, Ran<(usize, u64)>> = BTreeMap::new();
    let mut retained_occurrences = BTreeMap::new();
    let mut retained = Vec::with_capacity(candidates.len());
    let mut repeat_counts = BTreeMap::new();
    let mut suppressed_count = 0;
    // The first of each window, whatever became of its call.
    let mut firsts = BTreeMap::new();
    let mut repeated = BTreeSet::new();

    for (index, candidate) in candidates.iter().enumerate() {
        charge(
            candidate
                .rule_id
                .len()
                .saturating_add(candidate.entity.as_ref().map_or(0, |entity| entity.len()))
                .saturating_add(candidate.dedupe_key.len()),
        )?;
        if let Some(&is_retained) = retained_occurrences.get(&candidate.occurrence_id) {
            if is_retained {
                retained.push(index);
            }
            continue;
        }

        let Some(entity) = candidate.entity.as_ref() else {
            retained_occurrences.insert(candidate.occurrence_id, true);
            retained.push(index);
            continue;
        };
        let Some(timestamp) = candidate.occurred_at else {
            retained_occurrences.insert(candidate.occurrence_id, true);
            retained.push(index);
            continue;
        };

        let mut key = SuppressionKey {
            rule_id: candidate.rule_id.clone(),
            entity: entity.clone(),
            dedupe_key: candidate.dedupe_key.clone(),
            command: None,
        };
        let mut again = false;
        if let Some(attempt) = candidate.attempt {
            let first = firsts.get(&key);
            again = first.is_some_and(|first| timestamp - *first <= window);
            if !again {
                firsts.insert(key.clone(), timestamp);
            }
            key.command = Some(attempt.command);
        }
        let attempt = candidate.attempt;
        let anchors = anchors.entry(key).or_default();
        match anchors.before(attempt, timestamp, window) {
            Some((anchor_index, count)) => {
                *count += 1;
                repeat_counts.insert(*anchor_index, *count);
                suppressed_count += 1;
                retained_occurrences.insert(candidate.occurrence_id, false);
            }
            None => {
                anchors.add(attempt, timestamp, (index, 1));
                if again {
                    repeated.insert(index);
                }
                retained_occurrences.insert(candidate.occurrence_id, true);
                retained.push(index);
            }
        }
    }

    Ok(RepeatSuppression {
        retained,
        repeat_counts,
        suppressed_count,
        repeated,
    })
}

/// Walk the compiled correlation rules over a caller-selected retained set.
/// The rule slice order is authoritative for both output order and risk-cap
/// accounting.  Entity grouping is ordered to avoid map-iteration nondeterminism.
fn correlate_retained<E>(
    candidates: &[ProcessChainSessionCandidate],
    retained: &[usize],
    rules: &CompiledProcessChainRules,
    max_correlations_per_rule_entity: usize,
    max_correlation_risk_per_entity: u64,
    suppression_window: Duration,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Vec<CorrelationDecision>, E> {
    let mut by_entity: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &index in retained {
        charge(1)?;
        let Some(candidate) = candidates.get(index) else {
            continue;
        };
        if candidate.occurred_at.is_none() {
            continue;
        }
        let Some(entity) = candidate.entity.as_deref() else {
            continue;
        };
        by_entity.entry(entity).or_default().push(index);
    }

    let mut decisions = Vec::new();
    for indexes in by_entity.values_mut() {
        // Sorting compares each about as often as the count has bits.
        let depth = usize::BITS - indexes.len().leading_zeros();
        charge(indexes.len().saturating_mul(depth as usize))?;
        // `sort_by` is stable: equal occurred_at values retain caller order.
        indexes.sort_by(|left, right| {
            candidates[*left]
                .occurred_at
                .cmp(&candidates[*right].occurred_at)
        });
    }

    for indexes in by_entity.values() {
        let mut entity_risk = 0_u64;
        let sequence = Sequence::new(indexes, candidates, charge)?;
        for (rule_index, rule) in rules.correlations().iter().enumerate() {
            let limit = max_correlations_per_rule_entity;
            let sequences = find_sequences(rule, &sequence, limit, suppression_window, charge)?;
            // Tries of one correlation are measured alike, and take its risk once.
            let before = entity_risk;
            for (place, candidate_indexes) in sequences.into_iter().enumerate() {
                charge(candidate_indexes.len())?;
                let last = candidate_indexes.last();
                let attempt = last.and_then(|last| candidates[*last].attempt);
                let risk = attempt.map_or(entity_risk, |_| before);
                let risk_capped = risk.saturating_add(rule.score) > max_correlation_risk_per_entity;
                let effective_score = if risk_capped { 0 } else { rule.score };
                if !risk_capped && attempt.is_none_or(|attempt| attempt.finished.is_some()) {
                    entity_risk = risk.saturating_add(rule.score);
                }
                decisions.push(CorrelationDecision {
                    rule_index,
                    candidate_indexes,
                    effective_score,
                    risk_capped,
                    repeated: attempt.is_some() && place >= max_correlations_per_rule_entity,
                });
            }
        }
    }
    Ok(decisions)
}

/// One entity's candidates in time order. Candidates a step cannot tell apart
/// share a kind, so that a rule is matched against few names.
struct Sequence<'a> {
    indexes: &'a [usize],
    times: Vec<OffsetDateTime>,
    kinds: Vec<&'a ProcessChainSessionCandidate>,
    /// The kind at each position.
    kind: Vec<usize>,
    attempts: Vec<Option<Attempt>>,
}

impl<'a> Sequence<'a> {
    fn new<E>(
        indexes: &'a [usize],
        candidates: &'a [ProcessChainSessionCandidate],
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut known = BTreeMap::new();
        let mut sequence = Self {
            indexes,
            times: Vec::with_capacity(indexes.len()),
            kinds: Vec::new(),
            kind: Vec::with_capacity(indexes.len()),
            attempts: Vec::with_capacity(indexes.len()),
        };
        for index in indexes {
            let candidate = &candidates[*index];
            charge(names_len(candidate))?;
            let names = (&candidate.category, &candidate.rule_id, &candidate.child);
            sequence.kind.push(*known.entry(names).or_insert_with(|| {
                sequence.kinds.push(candidate);
                sequence.kinds.len() - 1
            }));
            sequence.attempts.push(candidate.attempt);
            // Only timed candidates are grouped by entity.
            sequence
                .times
                .push(candidate.occurred_at.unwrap_or(OffsetDateTime::UNIX_EPOCH));
        }
        Ok(sequence)
    }
}

fn names_len(candidate: &ProcessChainSessionCandidate) -> usize {
    candidate
        .category
        .len()
        .saturating_add(candidate.rule_id.len())
        .saturating_add(candidate.child.len())
}

/// The first `limit` sequences, one per start: from each candidate on, every step
/// takes the first match after the one before it, within the window of the start.
/// Every [`Attempt`] ends one, unless the same command ended one within `repeats` before
/// it and finished.
fn find_sequences<E>(
    rule: &telltale_rules::process_chain::CompiledCorrelationRule,
    sequence: &Sequence<'_>,
    limit: usize,
    repeats: Duration,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Vec<Vec<usize>>, E> {
    let window = Duration::seconds(rule.window_seconds as i64);
    // Ascending positions of the matches of each step.
    let mut steps = Vec::with_capacity(rule.steps.len());
    for step in &rule.steps {
        let mut matches = Vec::with_capacity(sequence.kinds.len());
        for kind in &sequence.kinds {
            charge(names_len(kind))?;
            matches.push(step.matches(&kind.category, &kind.rule_id, &kind.child));
        }
        if !matches.contains(&true) {
            return Ok(Vec::new());
        }
        charge(sequence.kind.len())?;
        let positions = sequence.kind.iter().enumerate();
        steps.push(
            positions
                .filter(|(_, kind)| matches[**kind])
                .map(|(position, _)| position)
                .collect::<Vec<_>>(),
        );
    }
    let mut sequences = Vec::new();
    // Up to where attempts ended a sequence, and what those that finished ran.
    let mut reached = 0;
    let mut finished = BTreeMap::<CommandDigest, Ran<()>>::new();
    let mut ended = 0;
    for start in 0..sequence.indexes.len() {
        if ended >= limit {
            break;
        }
        let mut next = start;
        let mut matched = Vec::with_capacity(steps.len());
        for (step, positions) in steps.iter().enumerate() {
            charge(1)?;
            let last = step + 1 == steps.len();
            if last {
                next = next.max(reached);
            }
            let after = positions.partition_point(|position| *position < next);
            if after == positions.len() {
                // No later start finds one either.
                return Ok(sequences);
            }
            for position in &positions[after..] {
                if sequence.times[*position] - sequence.times[start] > window {
                    break;
                }
                let attempt = sequence.attempts[*position].filter(|_| last);
                if let Some(attempt) = attempt {
                    charge(matched.len())?;
                    reached = position + 1;
                    let ran = finished.entry(attempt.command).or_default();
                    let time = sequence.times[*position];
                    if ran.before(Some(attempt), time, repeats).is_none() {
                        let steps = matched.iter().copied();
                        sequences.push(steps.chain([sequence.indexes[*position]]).collect());
                        ran.add(Some(attempt), time, ());
                    }
                    continue;
                }
                matched.push(sequence.indexes[*position]);
                next = position + 1;
                break;
            }
            if matched.len() <= step {
                break;
            }
        }
        if matched.len() == steps.len() {
            sequences.push(matched);
            ended += 1;
        }
    }
    Ok(sequences)
}

#[cfg(test)]
mod tests;
