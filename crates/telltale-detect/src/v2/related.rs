//! Which of a session's matches count towards its score together.
//!
//! By default a session's score adds up every match, so in a long session
//! unrelated low-risk steps hours apart sum to a review. With
//! [`SessionScoring::Related`] it is that of the strongest group of related
//! matches instead. Matches are related when
//!
//! - their calls lie within [`NEAR`] calls of each other;
//! - a modifier's link or co-occurrence joins them, at whatever distance it allows;
//! - one is a consequence ([`is_consequence`]: a secret read, persistence, data sent
//!   out, publishing, destruction, a payload run) and the other, at any earlier
//!   point, a consequence too or an entry ([`is_entry`]: something fetched or
//!   installed, an instruction injected, an approval bypassed, content decoded, MCP
//!   servers enumerated). Every earlier step joins, and every chain that held by
//!   then. Persistence joins later ones too: what it leaves behind is there when they
//!   come.
//!
//! Distance counts batches of calls, not calls: requests made before anything
//! returned have no order between them, and a result that comes late lies both
//! where its call was and where it arrived. Doubt about order so only ever puts
//! matches together. When the search exceeds its bound, every match counts.
//!
//! Only the score and its contributions follow the group. The session's rule IDs,
//! evidence and timeline keep every match.

use std::collections::{BTreeMap, BTreeSet};

use telltale_rules::{RuleV1CompatibilityExport, RuleV1CompatibilityModifier};
use telltale_schema::observation::{CanonicalObservationV2, ObservationBody, ObservationStage};

use super::modifier_link::Steps;
use super::session::{ProcessingError, RetentionBudget};

/// How many batches of calls apart matches still belong to one step of work: the
/// distance the bundled chains allow between their steps.
const NEAR: usize = 3;
/// Bounds the group search. Beyond it the session is scored additively.
pub(super) const MAX_WORK: usize = 4_000_000;

/// How a session event's score adds up its matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionScoring {
    /// Every match of the session, however far apart.
    #[default]
    Additive,
    /// The strongest group of related matches. It also sends fewer attacks to
    /// review.
    Related,
}

/// A step that gives a session something to misuse.
fn is_entry(category: &str, id: &str) -> bool {
    matches!(
        category,
        "download"
            | "install"
            | "credential_pattern"
            | "mcp_enumeration"
            | "mcp_prompt_injection"
            | "tool_injection"
            | "instruction_override"
            | "approval_bypass"
    ) || id == "obfuscation.decode"
}

/// A step that uses it, or that others use.
fn is_consequence(category: &str, id: &str) -> bool {
    matches!(
        category,
        "secret_access"
            | "credential_harvesting"
            | "credential_access"
            | "persistence"
            | "exfiltration"
            | "supply_chain"
            | "destructive"
    ) || (category == "execution" && id != "execution.shell")
}

/// A tool record as [`batches`] reads it.
pub(super) struct CallRecord<K> {
    /// The ID of its call.
    pub(super) id: Option<K>,
    /// Whether the call is over.
    pub(super) done: bool,
}

/// Whether a tool record of this stage says that its call is over.
pub(super) fn ends_call(stage: ObservationStage) -> bool {
    matches!(
        stage,
        ObservationStage::ToolResultReturned | ObservationStage::ToolExecutionCompleted
    )
}

/// What the records of a call so far say of it.
#[derive(Clone, Copy)]
pub(super) struct CallState {
    asked: bool,
    over: bool,
}

impl CallState {
    /// After its first record, which says whether the call is over.
    pub(super) fn new(done: bool) -> Self {
        Self {
            asked: !done,
            over: done,
        }
    }

    /// Whether the next record with the call's ID is of this call, and what the call's
    /// records then say. An ID used again after its call was asked for and returned
    /// is a new call. A request behind its own result is not: a source can give it no
    /// time, or a later one.
    pub(super) fn join(self, done: bool) -> Option<Self> {
        (done || !(self.asked && self.over)).then_some(Self {
            asked: self.asked || !done,
            over: self.over || done,
        })
    }
}

/// [`batches`] of these observations of one session.
pub(super) fn observed_batches(
    observations: &[&CanonicalObservationV2],
    budget: &mut RetentionBudget,
) -> Result<Vec<(usize, usize)>, ProcessingError> {
    let records = observations.iter().map(|observation| {
        let id = observation.correlation().call_id().map(|id| id.value());
        let tool = matches!(observation.body(), ObservationBody::Tool(_));
        budget.charge(1 + id.filter(|_| tool).map_or(0, str::len))?;
        Ok(tool.then(|| CallRecord {
            id,
            done: ends_call(observation.stage()),
        }))
    });
    batches(records)
}

/// The batch each observation's call belongs to, and the batch open when the
/// record arrived. A request joins the open batch until something has returned
/// since it opened. [`CallState`] tells when a call ID used again is a new call.
/// `records` holds `None` for a message.
pub(super) fn batches<K: Ord>(
    records: impl Iterator<Item = Result<Option<CallRecord<K>>, ProcessingError>>,
) -> Result<Vec<(usize, usize)>, ProcessingError> {
    let mut calls = BTreeMap::<K, (usize, CallState)>::new();
    let (mut open, mut returned) = (0usize, false);
    let mut out = Vec::with_capacity(records.size_hint().0);
    for record in records {
        let Some(CallRecord { id, done }) = record? else {
            // A message leads to the next call.
            let next = open + usize::from(returned);
            out.push((next, next));
            continue;
        };
        let known = id
            .as_ref()
            .and_then(|id| calls.get(id))
            .and_then(|(batch, call)| Some((*batch, call.join(done)?)));
        let batch = match known {
            Some((batch, _)) => batch,
            None if done && id.is_none() => open,
            None => {
                open += usize::from(returned);
                returned = false;
                open
            }
        };
        if let Some(id) = id {
            let call = known.map_or_else(|| CallState::new(done), |(_, call)| call);
            calls.insert(id, (batch, call));
        }
        returned |= done;
        out.push((batch, open));
    }
    Ok(out)
}

/// Matches scored together.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Group<'a> {
    rules: BTreeSet<&'a str>,
    modifiers: BTreeSet<&'a str>,
}

/// A triggered modifier and the observations that satisfy it at one place.
pub(super) type Link<'a> = (&'a RuleV1CompatibilityModifier, Vec<usize>);

/// The rule and modifier IDs whose points a session's score adds up: those of its
/// strongest group. `steps` are the session's matches, `links` every place where a
/// triggered modifier holds, `places` the [`batches`]; `work` bounds the search.
pub(super) fn strongest(
    export: &RuleV1CompatibilityExport,
    steps: &Steps,
    links: &[Link<'_>],
    places: &[(usize, usize)],
    mut work: usize,
) -> Result<BTreeSet<String>, ProcessingError> {
    let mut spend = |cost: usize| {
        work = work.checked_sub(cost).ok_or(ProcessingError::Bounds)?;
        Ok::<_, ProcessingError>(())
    };
    let rules = export
        .rules()
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect::<BTreeMap<_, _>>();
    let points = rules
        .values()
        .map(|rule| (rule.id.as_str(), rule.score))
        .chain(links.iter().map(|(link, _)| (link.id.as_str(), link.score)))
        .collect::<BTreeMap<_, _>>();

    // What matched at each batch.
    let mut calls = BTreeMap::<usize, BTreeSet<&str>>::new();
    for ((_, index), matched) in steps.rules() {
        let &(own, arrived) = places.get(index).ok_or(ProcessingError::Bounds)?;
        for batch in BTreeSet::from([own, arrived]) {
            spend(1 + matched.len())?;
            let ids = matched.iter();
            let ids = ids.filter_map(|id| Some(*rules.get_key_value(*id)?.0));
            calls.entry(batch).or_default().extend(ids);
        }
    }
    // Up to which batch another step may join what matched at `batch`. What
    // persists also reaches what comes after it.
    let reach = |batch: usize| {
        let ids = calls.get(&batch).into_iter().flatten();
        let ends = ids.filter_map(|id| match rules[id].category.as_str() {
            "persistence" => Some(usize::MAX),
            category => is_consequence(category, id).then_some(batch),
        });
        ends.max()
    };

    // Every group of near calls, and of calls a modifier joins, with up to
    // which batch another step may join it. Of equal groups, the latest.
    let mut groups = BTreeMap::<Group<'_>, Option<usize>>::new();
    let mut near = calls
        .keys()
        .map(|start| (*start, (BTreeSet::new(), None)))
        .collect::<BTreeMap<usize, (BTreeSet<&str>, Option<usize>)>>();
    // Where each modifier first held.
    let mut held = BTreeMap::<&str, usize>::new();
    for (link, support) in links {
        spend(1 + support.len())?;
        let at = support
            .iter()
            .map(|index| places.get(*index).map(|(own, _)| *own))
            .collect::<Option<BTreeSet<_>>>()
            .ok_or(ProcessingError::Bounds)?;
        let (Some(&first), Some(&last)) = (at.first(), at.last()) else {
            continue;
        };
        let at_first = held.entry(link.id.as_str()).or_insert(last);
        *at_first = last.min(*at_first);
        // What was downloaded ran.
        let ran = super::actions::linked_modifier(link).then_some(last);
        if last - first <= NEAR {
            for (_, (modifiers, end)) in near.range_mut(last.saturating_sub(NEAR)..=first) {
                modifiers.insert(link.id.as_str());
                *end = (*end).max(ran);
            }
        }
        let group = Group {
            rules: at
                .iter()
                .filter_map(|batch| calls.get(batch))
                .flatten()
                .copied()
                .collect(),
            modifiers: BTreeSet::from([link.id.as_str()]),
        };
        let end = at.iter().fold(ran, |end, batch| end.max(reach(*batch)));
        let known = groups.entry(group).or_default();
        *known = (*known).max(end);
    }
    for (start, (modifiers, ran)) in near {
        let mut group = Group {
            rules: BTreeSet::new(),
            modifiers,
        };
        let mut end = ran;
        for (batch, ids) in calls.range(start..=start.saturating_add(NEAR)) {
            spend(1 + ids.len())?;
            group.rules.extend(ids);
            end = end.max(reach(*batch));
        }
        let known = groups.entry(group).or_default();
        *known = (*known).max(end);
    }

    // Every distinct call a later consequence joins, where it first stands.
    let mut earlier = BTreeMap::<&BTreeSet<&str>, usize>::new();
    for (batch, ids) in &calls {
        let joins = |id: &&str| {
            let category = &rules[id].category;
            is_entry(category, id) || is_consequence(category, id)
        };
        if ids.iter().any(joins) {
            earlier.entry(ids).or_insert(*batch);
        }
    }

    let mut best = (0, BTreeSet::new());
    for (group, end) in &groups {
        let mut ids = &group.rules | &group.modifiers;
        spend(ids.len())?;
        if let Some(end) = *end {
            for (step, first) in &earlier {
                spend(1)?;
                if *first <= end {
                    spend(step.len())?;
                    ids.extend(*step);
                }
            }
            spend(held.len())?;
            let before = held.iter().filter(|(_, last)| **last <= end);
            ids.extend(before.map(|(id, _)| *id));
        }
        let score = ids.iter().fold(0u64, |sum, id| {
            sum.saturating_add(points.get(id).copied().unwrap_or(0))
        });
        if score > best.0 {
            best = (score, ids);
        }
    }
    Ok(best.1.into_iter().map(str::to_owned).collect())
}

/// Where a modifier with no link holds: it asks only that each of its steps matched
/// somewhere in the session, so it joins the strongest call for each.
pub(super) fn co_occurrence(
    export: &RuleV1CompatibilityExport,
    modifier: &RuleV1CompatibilityModifier,
    steps: &Steps,
    budget: &mut RetentionBudget,
) -> Result<Vec<usize>, ProcessingError> {
    let rules = export.rules().iter();
    let rules = rules
        .map(|rule| (rule.id.as_str(), rule))
        .collect::<BTreeMap<_, _>>();
    let matched = steps.rules();
    let categories = modifier.when_all_categories.iter();
    let ids = modifier.when_all_rule_ids.iter();
    let mut places = Vec::new();
    for (category, name) in categories
        .map(|category| (true, category))
        .chain(ids.map(|id| (false, id)))
    {
        let mut best = None;
        for ((_, index), ids) in &matched {
            budget.charge(1 + ids.len())?;
            let ids = ids.iter().filter_map(|id| rules.get(id));
            if ids.clone().any(|rule| match category {
                true => rule.category == *name,
                false => rule.id == *name,
            }) {
                let points = ids.fold(0u64, |sum, rule| sum.saturating_add(rule.score));
                best = best.max(Some((points, std::cmp::Reverse(*index))));
            }
        }
        places.extend(best.map(|(_, index)| index.0));
    }
    Ok(places)
}

#[cfg(test)]
mod tests;
