//! Declared chain links: which matched observations a modifier with a `link`
//! may combine. Session scoring and action findings share this search.

use super::related::{CallState, ends_call};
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
#[derive(Clone, Default)]
pub(super) struct Steps {
    times: BTreeMap<Key, Option<OffsetDateTime>>,
    ids: BTreeMap<String, BTreeSet<Key>>,
    categories: BTreeMap<String, BTreeSet<Key>>,
    timed: BTreeSet<(OffsetDateTime, usize)>,
    untimed: BTreeSet<usize>,
    /// Whether the observations are not in the order of a session: by time, then
    /// those without one.
    out_of_order: bool,
}

impl Steps {
    pub(super) fn insert(
        &mut self,
        key: Key,
        time: Option<OffsetDateTime>,
        ids: &[&str],
        categories: &[&str],
    ) {
        self.set_time(key, time);
        for (named, names) in [(&mut self.ids, ids), (&mut self.categories, categories)] {
            for name in names {
                add(named, name, key);
            }
        }
    }

    fn set_time(&mut self, key: Key, time: Option<OffsetDateTime>) {
        self.times.insert(key, time);
        if let Some(time) = time {
            let place = (time, key.1);
            let before = self.timed.range(..place).next_back();
            let after = self.timed.range(place..).next();
            self.out_of_order |= before.is_some_and(|(_, before)| *before > key.1)
                || after.is_some_and(|(_, after)| *after < key.1);
            self.timed.insert(place);
            self.out_of_order |= self.untimed.first().is_some_and(|at| *at < key.1);
        } else {
            let last = self.timed.last();
            self.out_of_order |= last.is_some_and(|(_, at)| *at > key.1);
            self.untimed.insert(key.1);
        }
    }

    /// The first observation no older than `start`, as far as that is known.
    fn first_since(&self, start: OffsetDateTime) -> usize {
        let first = self.timed.range((start, 0)..).next();
        first
            .filter(|_| !self.out_of_order)
            .map_or(0, |(_, at)| *at)
    }

    /// The rules that matched at each step.
    pub(super) fn rules(&self) -> BTreeMap<Key, BTreeSet<&str>> {
        let mut rules = BTreeMap::<Key, BTreeSet<&str>>::new();
        for (id, keys) in &self.ids {
            for key in keys {
                rules.entry(*key).or_default().insert(id);
            }
        }
        rules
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
#[derive(Clone)]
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
#[derive(Clone)]
pub(super) struct Sequence<'a> {
    requirements: Vec<(bool, &'a str)>,
    window: Duration,
    /// The observations in the window that meet each requirement. The first one of a
    /// link that uses it up is taken out, so that one start completes a chain once.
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
    /// requirement costs nothing, and each is dropped once. A link that does not use
    /// its first one up leaves it for the next, which finds it as directly.
    pub(super) fn complete(
        &mut self,
        (index, time): (usize, OffsetDateTime),
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        uses_up: bool,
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
        if uses_up {
            self.steps[0].remove(&support[0]);
        }
        Ok(Some(support))
    }

    /// When a first step was that no link used up.
    pub(super) fn time(&self, step: usize) -> Option<OffsetDateTime> {
        self.steps[0].get(&step).copied()
    }

    /// Uses a first step up, and says whether it was still there.
    pub(super) fn take(&mut self, step: usize) -> bool {
        self.steps[0].remove(&step).is_some()
    }

    /// Puts back what [`Self::take`] took.
    pub(super) fn put_back(&mut self, step: usize, time: OffsetDateTime) {
        self.steps[0].insert(step, time);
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
    /// A tool record of the call with this ID, and whether it says the call is over;
    /// see [`ends_call`].
    Known(K, bool),
    /// A tool record without a call ID: a result, or any other.
    Result,
    Tool,
    /// A message or another record.
    Other,
}

/// The tool-call position of each observation. A call and its result share a
/// position through their call ID; [`CallState`] tells when one used again is a new
/// call. A tool record without one starts a new call,
/// or joins the previous call when it is a result. Messages and other records
/// take the position of the next call, so they add no distance.
pub(super) struct Calls<K> {
    /// The position of each call.
    known: BTreeMap<K, (usize, CallState)>,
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
            Call::Known(id, done) => {
                let known = self.known.get_mut(&id);
                if let Some((position, call)) = known
                    && let Some(joined) = call.join(done)
                {
                    *call = joined;
                    return *position;
                }
                *next += 1;
                self.known.insert(id, (*next - 1, CallState::new(done)));
                *next - 1
            }
            Call::Result => next.saturating_sub(1),
            Call::Tool => {
                *next += 1;
                *next - 1
            }
            Call::Other => *next,
        }
    }
}

/// What a tool record with a call ID says of its call.
pub(super) struct Told<K> {
    pub(super) id: K,
    /// It is the request.
    pub(super) asks: bool,
    /// See [`ends_call`].
    pub(super) done: bool,
    /// It is a result that reports no error.
    pub(super) succeeded: bool,
}

impl<'a> Told<&'a str> {
    pub(super) fn of(observation: &'a CanonicalObservationV2) -> Option<Self> {
        let ObservationBody::Tool(tool) = observation.body() else {
            return None;
        };
        let stage = observation.stage();
        Some(Self {
            id: observation.correlation().call_id()?.value(),
            asks: stage == ObservationStage::ToolRequested,
            done: ends_call(stage),
            succeeded: stage == ObservationStage::ToolResultReturned
                && tool.is_error() == Some(false),
        })
    }
}

/// Of each record of one session, in its order, where the call it is of finished
/// without an error: the place of the result that says so, from which on it counts. A
/// result is of the last call before it with its ID, so a stopped call whose ID is used
/// again did not finish with the later one. Where two asked under one ID before
/// anything returned, neither is known to have finished.
pub(super) fn finished<K: Ord>(
    records: impl Iterator<Item = Option<Told<K>>>,
) -> Vec<Option<usize>> {
    /// The last call with an ID.
    struct Last {
        call: usize,
        asked: bool,
        /// Another call asked under the ID too.
        shared: bool,
        over: bool,
    }
    let mut last = BTreeMap::<K, Last>::new();
    let mut succeeded = Vec::new();
    let calls = records.enumerate().map(|(at, told)| {
        let told = told?;
        let new = |succeeded: &mut Vec<Option<usize>>| {
            succeeded.push(None);
            Last {
                call: succeeded.len() - 1,
                asked: false,
                shared: false,
                over: false,
            }
        };
        let last = last.entry(told.id).or_insert_with(|| new(&mut succeeded));
        if !told.done && last.over {
            *last = new(&mut succeeded);
        }
        last.shared |= told.asks && last.asked;
        last.asked |= told.asks;
        last.over |= told.done;
        if told.succeeded && !last.shared {
            succeeded[last.call].get_or_insert(at);
        }
        Some(last.call)
    });
    let calls = calls.collect::<Vec<_>>();
    let calls = calls.into_iter();
    calls.map(|call| succeeded[call?]).collect()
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
                    Call::Known(id.value(), ends_call(observation.stage()))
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

/// A session's matched observations as the steps of `modifier`, or of any.
/// `occurrences` maps each matched rule ID to the observations it matched; those of a
/// rule the modifier does not name are steps of no link.
pub(super) fn session_steps(
    export: &RuleV1CompatibilityExport,
    modifier: Option<&RuleV1CompatibilityModifier>,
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
            .filter(|category| {
                modifier.is_none_or(|modifier| modifier.when_all_categories.contains(category))
            });
        let named = modifier.is_none_or(|modifier| modifier.when_all_rule_ids.contains(id));
        if category.is_none() && !named {
            continue;
        }
        for &index in indexes {
            budget.charge(1)?;
            let position = *positions.get(index).ok_or(ProcessingError::Bounds)?;
            let key = (position, index);
            if !steps.times.contains_key(&key) {
                steps.set_time(key, session.time(index, budget)?);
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
/// fill several steps. `starts` are the ones that may fill the first requirement
/// ([`starts`]), without those of earlier links, so one start completes a chain
/// once.
pub(super) fn support(
    modifier: &RuleV1CompatibilityModifier,
    link: &ModifierLink,
    steps: &Steps,
    end: Key,
    starts: &BTreeSet<Key>,
    work: &mut SearchWork,
    budget: &mut RetentionBudget,
) -> Result<Option<Vec<Key>>, ProcessingError> {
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
        .enumerate()
        .map(|(at, requirement)| match at {
            0 => Some(starts),
            _ => steps.matching(*requirement),
        })
        .collect::<Vec<_>>();
    // At one place, only the observations from `since` up to the end can link.
    let since = match (link.minutes, end_time) {
        (Some(minutes), Some(time)) => steps.first_since(*time - Duration::minutes(minutes.into())),
        _ => 0,
    };
    // Whether a step that meets the requirement may fill it.
    let mut eligible = |key: Key| {
        work.step(budget)?;
        Ok::<_, ProcessingError>(
            key.1 <= end.1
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
        // Each place is entered once, at the first observation that can link.
        let mut at = from;
        loop {
            let next = if back {
                (lowest <= at).then(|| keys.range(lowest..=at).next_back())
            } else {
                (at <= highest).then(|| keys.range(at..=highest).next())
            };
            let Some(&key) = next.flatten() else {
                return Ok(None);
            };
            if eligible(key)? {
                return Ok::<_, ProcessingError>(Some(key));
            }
            let (place, index) = key;
            let next = if back {
                if index > end.1 {
                    Some((place, end.1))
                } else if index > since {
                    Some((place, index - 1))
                } else {
                    place.checked_sub(1).map(|place| (place, usize::MAX))
                }
            } else if index >= end.1 {
                place.checked_add(1).map(|place| (place, 0))
            } else {
                Some((place, since.max(index + 1)))
            };
            let Some(next) = next else {
                return Ok(None);
            };
            at = next;
        }
    };
    for (own, keys) in matching.iter().enumerate() {
        let meets = keys.is_some_and(|keys| keys.contains(&end));
        if !meets {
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
            return Ok(Some(chosen));
        }
    }
    Ok(None)
}

/// Whether an observation can start a link of `modifier`: it meets the first
/// requirement.
pub(super) fn starts(
    modifier: &RuleV1CompatibilityModifier,
    ids: &[&str],
    categories: &[&str],
) -> bool {
    match requirements(modifier).first() {
        Some((true, category)) => categories.contains(category),
        Some((false, id)) => ids.contains(id),
        None => false,
    }
}

/// The observations behind the first `most` links of `modifier` in the session.
/// One start completes one link, as for action findings, if a link `uses_up` its own.
pub(super) fn links_in_session(
    modifier: &RuleV1CompatibilityModifier,
    link: &ModifierLink,
    steps: &Steps,
    most: usize,
    uses_up: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<usize>>, ProcessingError> {
    let mut work = SearchWork::default();
    let first = requirements(modifier).first().copied();
    let mut starts = first
        .and_then(|requirement| steps.matching(requirement))
        .cloned()
        .unwrap_or_default();
    let mut links = Vec::new();
    for &end in steps.times.keys() {
        if links.len() == most {
            break;
        }
        let linked = support(modifier, link, steps, end, &starts, &mut work, budget)?;
        if let Some(linked) = linked {
            if uses_up {
                starts.remove(&linked[0]);
            }
            links.push(linked.into_iter().map(|key| key.1).collect());
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests;
