//! Pure process-chain session semantics for Detection v2.
//!
//! This module deliberately knows nothing about Event3, canonical observations,
//! or DetectorResult. The canonical adapter supplies the facts required to
//! suppress repeats and walk compiled correlations, then adapts the decisions.

use std::collections::BTreeMap;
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
}

impl Default for ProcessChainSessionConfig {
    fn default() -> Self {
        Self {
            suppression_window: DEFAULT_SUPPRESSION_WINDOW,
            max_correlations_per_rule_entity: DEFAULT_MAX_CORRELATIONS_PER_RULE_ENTITY,
            max_correlation_risk_per_entity: DEFAULT_MAX_CORRELATION_RISK_PER_ENTITY,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepeatSuppression {
    pub(crate) retained: Vec<usize>,
    pub(crate) repeat_counts: BTreeMap<usize, u64>,
    pub(crate) suppressed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorrelationDecision {
    pub(crate) rule_index: usize,
    pub(crate) candidate_indexes: Vec<usize>,
    pub(crate) effective_score: u64,
    pub(crate) risk_capped: bool,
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
    let mut anchors: BTreeMap<SuppressionKey, (usize, OffsetDateTime, u64)> = BTreeMap::new();
    let mut retained_occurrences = BTreeMap::new();
    let mut retained = Vec::with_capacity(candidates.len());
    let mut repeat_counts = BTreeMap::new();
    let mut suppressed_count = 0;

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

        let key = SuppressionKey {
            rule_id: candidate.rule_id.clone(),
            entity: entity.clone(),
            dedupe_key: candidate.dedupe_key.clone(),
        };
        match anchors.get_mut(&key) {
            Some((anchor_index, anchor_time, count)) if timestamp - *anchor_time <= window => {
                *count += 1;
                repeat_counts.insert(*anchor_index, *count);
                suppressed_count += 1;
                retained_occurrences.insert(candidate.occurrence_id, false);
            }
            _ => {
                anchors.insert(key, (index, timestamp, 1));
                retained_occurrences.insert(candidate.occurrence_id, true);
                retained.push(index);
            }
        }
    }

    Ok(RepeatSuppression {
        retained,
        repeat_counts,
        suppressed_count,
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
            let sequences =
                find_sequences(rule, &sequence, max_correlations_per_rule_entity, charge)?;
            for candidate_indexes in sequences {
                charge(candidate_indexes.len())?;
                let risk_capped =
                    entity_risk.saturating_add(rule.score) > max_correlation_risk_per_entity;
                let effective_score = if risk_capped { 0 } else { rule.score };
                if !risk_capped {
                    entity_risk = entity_risk.saturating_add(rule.score);
                }
                decisions.push(CorrelationDecision {
                    rule_index,
                    candidate_indexes,
                    effective_score,
                    risk_capped,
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
        };
        for index in indexes {
            let candidate = &candidates[*index];
            charge(names_len(candidate))?;
            let names = (&candidate.category, &candidate.rule_id, &candidate.child);
            sequence.kind.push(*known.entry(names).or_insert_with(|| {
                sequence.kinds.push(candidate);
                sequence.kinds.len() - 1
            }));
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
fn find_sequences<E>(
    rule: &telltale_rules::process_chain::CompiledCorrelationRule,
    sequence: &Sequence<'_>,
    limit: usize,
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
    for start in 0..sequence.indexes.len() {
        if sequences.len() >= limit {
            break;
        }
        let mut next = start;
        let mut matched = Vec::with_capacity(steps.len());
        for positions in &steps {
            charge(1)?;
            let after = positions.partition_point(|position| *position < next);
            let Some(position) = positions.get(after) else {
                // No later start finds one either.
                return Ok(sequences);
            };
            if sequence.times[*position] - sequence.times[start] > window {
                break;
            }
            matched.push(sequence.indexes[*position]);
            next = position + 1;
        }
        if matched.len() == steps.len() {
            sequences.push(matched);
        }
    }
    Ok(sequences)
}

/// A completion-anchored sequence for streaming action correlations. Work is
/// explicitly debited even for candidates that cannot satisfy a predecessor.
pub(crate) fn ordered_predecessors(
    end_index: usize,
    window: Duration,
    steps: usize,
    timestamp: impl Fn(usize) -> OffsetDateTime,
    matches: impl Fn(usize, usize) -> bool,
    remaining_work: &mut usize,
) -> Result<Option<Vec<usize>>, ()> {
    if steps == 0 || !matches(steps - 1, end_index) {
        return Ok(None);
    }
    let end = timestamp(end_index);
    let mut previous = end;
    let mut support = Vec::with_capacity(steps);
    let mut step = steps - 1;
    for index in (0..=end_index).rev() {
        *remaining_work = remaining_work.checked_sub(1).ok_or(())?;
        let time = timestamp(index);
        if time > previous || end - time > window {
            continue;
        }
        if matches(step, index) {
            support.push(index);
            previous = time;
            if step == 0 {
                support.reverse();
                return Ok(Some(support));
            }
            step -= 1;
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
