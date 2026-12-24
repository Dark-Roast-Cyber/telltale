//! Declared chain links: which matched observations a modifier with a `link`
//! may combine. Session scoring and action findings share this search.

use super::session::{ProcessingError, RetentionBudget};
use std::collections::{BTreeMap, BTreeSet};
use telltale_rules::{
    ModifierLink, ModifierLinkOrder, RuleV1CompatibilityExport, RuleV1CompatibilityModifier,
};
use telltale_schema::observation::{CanonicalObservationV2, ObservationBody, ObservationStage};
use time::{Duration, OffsetDateTime};

/// A step's place: its tool-call position, then its observation.
pub(super) type Key = (usize, usize);

/// Matched observations, found by what they matched.
#[derive(Default)]
pub(super) struct Steps {
    times: BTreeMap<Key, Option<OffsetDateTime>>,
    ids: BTreeMap<String, BTreeSet<Key>>,
    categories: BTreeMap<String, BTreeSet<Key>>,
}

impl Steps {
    pub(super) fn insert(
        &mut self,
        key: Key,
        time: Option<OffsetDateTime>,
        ids: &[&str],
        categories: &[&str],
    ) {
        self.times.insert(key, time);
        for (named, names) in [(&mut self.ids, ids), (&mut self.categories, categories)] {
            for name in names {
                add(named, name, key);
            }
        }
    }

    fn matching(&self, (category, name): (bool, &str)) -> Option<&BTreeSet<Key>> {
        if category {
            self.categories.get(name)
        } else {
            self.ids.get(name)
        }
    }
}

fn add(named: &mut BTreeMap<String, BTreeSet<Key>>, name: &str, key: Key) {
    match named.get_mut(name) {
        Some(keys) => _ = keys.insert(key),
        None => _ = named.insert(name.to_owned(), BTreeSet::from([key])),
    }
}

/// The steps a search for links looks at. The first million of a session are
/// free, as they always were; those past it are charged to the source.
pub(super) struct SearchWork(usize);

impl Default for SearchWork {
    fn default() -> Self {
        Self(1_000_000)
    }
}

impl SearchWork {
    pub(super) fn step(&mut self, budget: &mut RetentionBudget) -> Result<(), ProcessingError> {
        #[cfg(test)]
        tests::search_steps::STEPS.with(|steps| steps.set(steps.get() + 1));
        match self.0.checked_sub(1) {
            Some(free) => self.0 = free,
            None => budget.charge(1)?,
        }
        Ok(())
    }
}

/// What a modifier requires, categories before rule IDs, as (whether it is a
/// category, name).
fn requirements(modifier: &RuleV1CompatibilityModifier) -> Vec<(bool, &str)> {
    let categories = modifier.when_all_categories.iter().map(|name| (true, name));
    let ids = modifier.when_all_rule_ids.iter().map(|name| (false, name));
    categories
        .chain(ids)
        .map(|(category, name)| (category, name.as_str()))
        .collect()
}

/// The timed steps of a modifier without a declared link: its requirements in
/// order, each a later observation than the one before, all within `window`.
/// Observations come in time order.
pub(super) struct Sequence<'a> {
    requirements: Vec<(bool, &'a str)>,
    window: Duration,
    /// The observations in the window that meet each requirement. A link's first
    /// one is taken out, so that one start completes a chain once.
    steps: Vec<BTreeMap<usize, OffsetDateTime>>,
}

impl<'a> Sequence<'a> {
    pub(super) fn new(modifier: &'a RuleV1CompatibilityModifier, window: Duration) -> Self {
        let requirements = requirements(modifier);
        Self {
            steps: vec![BTreeMap::new(); requirements.len()],
            requirements,
            window,
        }
    }

    /// Adds an observation and gives the link it completes: each requirement
    /// takes the latest observation before the next one's. One that meets no
    /// requirement costs nothing, and each is dropped once.
    pub(super) fn complete(
        &mut self,
        index: usize,
        time: OffsetDateTime,
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        work: &mut SearchWork,
        budget: &mut RetentionBudget,
    ) -> Result<Option<Vec<usize>>, ProcessingError> {
        let mut meets_last = false;
        for ((category, name), steps) in self.requirements.iter().zip(&mut self.steps) {
            meets_last = if *category { categories } else { ids }.contains(*name);
            if meets_last {
                work.step(budget)?;
                leave_window(steps, time - self.window, work, budget)?;
                steps.insert(index, time);
            }
        }
        if !meets_last {
            return Ok(None);
        }
        let mut support = vec![index];
        let before_last = self.requirements.len() - 1;
        for steps in self.steps[..before_last].iter_mut().rev() {
            work.step(budget)?;
            leave_window(steps, time - self.window, work, budget)?;
            let before = support[support.len() - 1];
            let Some((step, _)) = steps.range(..before).next_back() else {
                return Ok(None);
            };
            support.push(*step);
        }
        support.reverse();
        self.steps[0].remove(&support[0]);
        Ok(Some(support))
    }
}

/// Drops the steps before `start`.
fn leave_window(
    steps: &mut BTreeMap<usize, OffsetDateTime>,
    start: OffsetDateTime,
    work: &mut SearchWork,
    budget: &mut RetentionBudget,
) -> Result<(), ProcessingError> {
    while let Some(first) = steps.first_entry().filter(|step| *step.get() < start) {
        work.step(budget)?;
        first.remove();
    }
    Ok(())
}

/// What an observation is among a session's tool calls.
pub(super) enum Call<K> {
    /// A tool record of the call with this ID.
    Known(K),
    /// A tool record without a call ID: a result, or any other.
    Result,
    Tool,
    /// A message or another record.
    Other,
}

/// The tool-call position of each observation. A call and its result share a
/// position through their call ID. A tool record without one starts a new call,
/// or joins the previous call when it is a result. Messages and other records
/// take the position of the next call, so they add no distance.
pub(super) struct Calls<K> {
    known: BTreeMap<K, usize>,
    next: usize,
}

impl<K> Default for Calls<K> {
    fn default() -> Self {
        Self {
            known: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<K: Ord> Calls<K> {
    /// The position of the session's next observation.
    pub(super) fn place(&mut self, call: Call<K>) -> usize {
        let next = &mut self.next;
        match call {
            Call::Known(id) => *self.known.entry(id).or_insert_with(|| {
                *next += 1;
                *next - 1
            }),
            Call::Result => next.saturating_sub(1),
            Call::Tool => {
                *next += 1;
                *next - 1
            }
            Call::Other => *next,
        }
    }
}

/// The positions of these observations of one session; see [`Calls`].
pub(super) fn call_positions(
    observations: &[&CanonicalObservationV2],
    budget: &mut RetentionBudget,
) -> Result<Vec<usize>, ProcessingError> {
    let mut calls = Calls::default();
    observations
        .iter()
        .map(|observation| {
            let call = match (observation.body(), observation.correlation().call_id()) {
                (ObservationBody::Tool(_), Some(id)) => {
                    budget.charge(id.value().len())?;
                    Call::Known(id.value())
                }
                (ObservationBody::Tool(_), None)
                    if observation.stage() == ObservationStage::ToolResultReturned =>
                {
                    Call::Result
                }
                (ObservationBody::Tool(_), None) => Call::Tool,
                _ => Call::Other,
            };
            Ok(calls.place(call))
        })
        .collect()
}

/// A session's matched observations as the steps of `modifier`. `occurrences`
/// maps each matched rule ID to the observations it matched; those of a rule the
/// modifier does not name are steps of no link.
pub(super) fn session_steps(
    export: &RuleV1CompatibilityExport,
    modifier: &RuleV1CompatibilityModifier,
    occurrences: &BTreeMap<String, Vec<usize>>,
    session: &impl super::rule_v1::ReadSession,
    budget: &mut RetentionBudget,
) -> Result<Steps, ProcessingError> {
    let positions = session.call_positions(budget)?;
    let mut steps = Steps::default();
    for (id, indexes) in occurrences {
        let category = export
            .rules()
            .iter()
            .find(|rule| &rule.id == id)
            .map(|rule| &rule.category)
            .filter(|category| modifier.when_all_categories.contains(category));
        let named = modifier.when_all_rule_ids.contains(id);
        if category.is_none() && !named {
            continue;
        }
        for &index in indexes {
            budget.charge(1)?;
            let position = *positions.get(index).ok_or(ProcessingError::Bounds)?;
            let key = (position, index);
            if let std::collections::btree_map::Entry::Vacant(entry) = steps.times.entry(key) {
                entry.insert(session.time(index, budget)?);
            }
            if named {
                add(&mut steps.ids, id, key);
            }
            if let Some(category) = category {
                add(&mut steps.categories, category, key);
            }
        }
    }
    Ok(steps)
}

/// The observations that link `modifier`'s steps when the step at `end`
/// completes them, one per requirement (categories, then rule IDs). Every step
/// is `end` or an earlier observation; all lie within `link.calls` calls of
/// each other, in declared order unless the link allows any order, and within
/// `link.minutes` of `end` when both have a source time. One observation may
/// fill several steps. `first` filters the observation for the first
/// requirement, so one start completes a chain once.
pub(super) fn support(
    modifier: &RuleV1CompatibilityModifier,
    link: &ModifierLink,
    steps: &Steps,
    end: Key,
    first: impl Fn(usize) -> bool,
    work: &mut SearchWork,
    budget: &mut RetentionBudget,
) -> Result<Option<Vec<usize>>, ProcessingError> {
    let requirements = requirements(modifier);
    let Some(end_time) = steps.times.get(&end) else {
        return Ok(None);
    };
    let calls = usize::try_from(link.calls).map_err(|_| ProcessingError::Bounds)?;
    let lowest = (end.0.saturating_sub(calls), 0);
    let highest = (
        end.0.checked_add(calls).ok_or(ProcessingError::Bounds)?,
        usize::MAX,
    );
    let matching = requirements
        .iter()
        .map(|requirement| steps.matching(*requirement))
        .collect::<Vec<_>>();
    // Whether a step that meets the requirement may fill it.
    let mut eligible = |requirement: usize, key: Key| {
        work.step(budget)?;
        Ok::<_, ProcessingError>(
            key.1 <= end.1
                && (requirement != 0 || first(key.1))
                && match (link.minutes, steps.times.get(&key), end_time) {
                    (Some(minutes), Some(Some(time)), Some(end_time)) => {
                        (*end_time - *time).abs() <= Duration::minutes(minutes.into())
                    }
                    _ => true,
                },
        )
    };
    // The nearest step from `from` that may fill a requirement, looking back to
    // the lowest place or on to the highest.
    let mut nearest_step = |requirement: usize, from: Key, back: bool| {
        let Some(keys) = matching[requirement] else {
            return Ok(None);
        };
        let mut keys = if back {
            keys.range(lowest..=from)
        } else {
            keys.range(from..=highest)
        };
        while let Some(key) = if back { keys.next_back() } else { keys.next() } {
            if eligible(requirement, *key)? {
                return Ok::<_, ProcessingError>(Some(*key));
            }
        }
        Ok(None)
    };
    for (own, keys) in matching.iter().enumerate() {
        let meets = keys.is_some_and(|keys| keys.contains(&end));
        if !meets || own == 0 && !first(end.1) {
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
                    let Some(key) = nearest_step(requirement, bound, true)? else {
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
                    let Some(key) = nearest_step(requirement, bound, false)? else {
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
                    let left = nearest_step(requirement, end, true)?;
                    let right = nearest_step(requirement, end, false)?;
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

/// The observations behind the first `most` links of `modifier` in the session.
/// One start completes one link, as for action findings.
pub(super) fn links_in_session(
    modifier: &RuleV1CompatibilityModifier,
    link: &ModifierLink,
    steps: &Steps,
    most: usize,
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<usize>>, ProcessingError> {
    let mut work = SearchWork::default();
    let mut used = BTreeSet::new();
    let mut links = Vec::new();
    for &end in steps.times.keys() {
        if links.len() == most {
            break;
        }
        let first = |index| !used.contains(&index);
        let linked = support(modifier, link, steps, end, first, &mut work, budget)?;
        if let Some(linked) = linked {
            used.insert(linked[0]);
            links.push(linked);
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests;
