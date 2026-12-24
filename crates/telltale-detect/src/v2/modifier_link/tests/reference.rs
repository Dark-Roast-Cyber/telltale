//! The search that looks at every step of the window, which the index replaced.
use super::super::*;
use std::collections::VecDeque;

/// The rule IDs and categories one observation matched.
#[derive(Clone, Debug, Default)]
pub(super) struct Step {
    pub(super) time: Option<OffsetDateTime>,
    pub(super) ids: BTreeSet<String>,
    pub(super) categories: BTreeSet<String>,
}

pub(super) type Steps = BTreeMap<(usize, usize), Step>;

pub(super) fn support(
    modifier: &RuleV1CompatibilityModifier,
    link: &ModifierLink,
    steps: &Steps,
    end: (usize, usize),
    first: impl Fn(usize) -> bool,
    remaining_work: &mut usize,
) -> Result<Option<Vec<usize>>, ProcessingError> {
    let requirements = modifier
        .when_all_categories
        .iter()
        .map(|s| (true, s.as_str()))
        .chain(
            modifier
                .when_all_rule_ids
                .iter()
                .map(|s| (false, s.as_str())),
        )
        .collect::<Vec<_>>();
    let Some(last) = steps.get(&end) else {
        return Ok(None);
    };
    let calls = usize::try_from(link.calls).map_err(|_| ProcessingError::Bounds)?;
    let lowest = (end.0.saturating_sub(calls), 0);
    let highest = (
        end.0.checked_add(calls).ok_or(ProcessingError::Bounds)?,
        usize::MAX,
    );
    let mut eligible = |requirement: usize, key: (usize, usize), step: &Step| {
        *remaining_work = remaining_work
            .checked_sub(1)
            .ok_or(ProcessingError::Bounds)?;
        let (category, name) = requirements[requirement];
        Ok::<_, ProcessingError>(
            key.1 <= end.1
                && (requirement != 0 || first(key.1))
                && if category {
                    step.categories.contains(name)
                } else {
                    step.ids.contains(name)
                }
                && match (link.minutes, step.time, last.time) {
                    (Some(minutes), Some(time), Some(end_time)) => {
                        (end_time - time).abs() <= Duration::minutes(minutes.into())
                    }
                    _ => true,
                },
        )
    };
    for own in 0..requirements.len() {
        if !eligible(own, end, last)? {
            continue;
        }
        let mut chosen = vec![end; requirements.len()];
        let linked = match link.order {
            // Earlier requirements take the latest earlier step, later ones the
            // earliest later step: the narrowest span on each side.
            ModifierLinkOrder::Declared => {
                let mut complete = true;
                let mut bound = end;
                for requirement in (0..own).rev() {
                    let mut found = None;
                    for (key, step) in steps.range(lowest..=bound).rev() {
                        if eligible(requirement, *key, step)? {
                            found = Some(*key);
                            break;
                        }
                    }
                    let Some(key) = found else {
                        complete = false;
                        break;
                    };
                    chosen[requirement] = key;
                    bound = key;
                }
                bound = end;
                for (requirement, slot) in chosen.iter_mut().enumerate().skip(own + 1) {
                    if !complete {
                        break;
                    }
                    let mut found = None;
                    for (key, step) in steps.range(bound..=highest) {
                        if eligible(requirement, *key, step)? {
                            found = Some(*key);
                            break;
                        }
                    }
                    let Some(key) = found else {
                        complete = false;
                        break;
                    };
                    *slot = key;
                    bound = key;
                }
                complete && chosen[chosen.len() - 1].0 - chosen[0].0 <= calls
            }
            // Each requirement takes its nearest step on either side; a split
            // links when the farthest left and farthest right fit the window.
            ModifierLinkOrder::Any => {
                let mut nearest = Vec::new();
                for requirement in (0..requirements.len()).filter(|&r| r != own) {
                    let mut left = None;
                    for (key, step) in steps.range(lowest..=end).rev() {
                        if eligible(requirement, *key, step)? {
                            left = Some(*key);
                            break;
                        }
                    }
                    let mut right = None;
                    for (key, step) in steps.range(end..=highest) {
                        if eligible(requirement, *key, step)? {
                            right = Some(*key);
                            break;
                        }
                    }
                    nearest.push((requirement, left, right));
                }
                let mut split = None;
                for reach in std::iter::once(0).chain(
                    nearest
                        .iter()
                        .filter_map(|(_, left, _)| left.map(|key| end.0 - key.0)),
                ) {
                    let right = nearest
                        .iter()
                        .map(|(_, left, right)| match left {
                            Some(key) if end.0 - key.0 <= reach => Some(0),
                            _ => right.map(|key| key.0 - end.0),
                        })
                        .try_fold(0, |farthest, distance| distance.map(|d| d.max(farthest)));
                    if right.is_some_and(|right| reach + right <= calls) {
                        split = Some(reach);
                        break;
                    }
                }
                if let Some(reach) = split {
                    for (requirement, left, right) in &nearest {
                        chosen[*requirement] = match left {
                            Some(key) if end.0 - key.0 <= reach => *key,
                            _ => right.ok_or(ProcessingError::Evaluation)?,
                        };
                    }
                }
                split.is_some()
            }
        };
        if linked {
            return Ok(Some(chosen.into_iter().map(|key| key.1).collect()));
        }
    }
    Ok(None)
}

/// A timed step for [`ordered_support`].
pub(super) struct ActionStep {
    pub(super) index: usize,
    pub(super) time: OffsetDateTime,
    pub(super) ids: BTreeSet<String>,
    pub(super) categories: BTreeSet<String>,
}

pub(super) fn ordered_support(
    modifier: &RuleV1CompatibilityModifier,
    window: Duration,
    history: &VecDeque<ActionStep>,
    used: &BTreeSet<usize>,
    remaining_work: &mut usize,
) -> Option<Vec<usize>> {
    let requirements = requirements(modifier);
    ordered_predecessors(
        history.len() - 1,
        window,
        requirements.len(),
        |position| history[position].time,
        |step, position| {
            let candidate = &history[position];
            if step == 0 && used.contains(&candidate.index) {
                return false;
            }
            let (category, name) = requirements[step];
            if category {
                candidate.categories.contains(name)
            } else {
                candidate.ids.contains(name)
            }
        },
        remaining_work,
    )
    .unwrap()
    .map(|positions| {
        let indexes = positions.into_iter().map(|at| history[at].index);
        indexes.collect()
    })
}

fn ordered_predecessors(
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
