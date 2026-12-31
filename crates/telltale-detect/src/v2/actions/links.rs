//! The chains a session's actions complete, followed one observation at a time
//! in session order. It reads what rules matched and which files commands
//! download and run, never the text these were found in.
use super::downloads::{CallFiles, Downloads, ExecutedDownload, Name};
use super::{
    ACTION_CHAIN_WINDOW_SECONDS, ActionRemainder, ActionView, BundledProfiles, Completed,
    DetailedEvaluationOptions, ModifierGroups, ModifierKind, linked_score, piped_execution,
};
use crate::v2::modifier_link::{SearchWork, Sequence, Steps, support};
use crate::v2::session::{ProcessingError, RetentionBudget};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use telltale_rules::{
    RuleV1CompatibilityExport, RuleV1CompatibilityModifier, RuleV1CompatibilityRule,
};
use time::OffsetDateTime;

/// Where an observation stands in its session.
#[derive(Clone, Copy)]
pub(super) struct Place {
    pub(super) index: usize,
    /// Its tool-call position; read only when [`Links::reads_calls`].
    pub(super) call: usize,
    pub(super) time: Option<OffsetDateTime>,
    /// Whether it has a session. One without cannot link.
    pub(super) scoped: bool,
    /// From which observation on a chain it completes has used its first step up:
    /// itself, or where its call finished. `None` if it never does.
    pub(super) used_from: Option<usize>,
}

/// What an observation's commands do with files, asked for only when a link can
/// depend on it.
pub(super) trait Commands {
    /// What tells files apart.
    type File: Name;

    fn is_empty(&self) -> bool;

    /// The files they save a download to, if one of them `fetches`, and those they
    /// run, which matter only with one of the former or if a download `waits`.
    /// `call` tells the observation from the others of its session.
    fn files(
        &self,
        call: usize,
        fetches: bool,
        waits: bool,
        budget: &mut RetentionBudget,
    ) -> Result<CallFiles<Self::File>, ProcessingError>;

    /// Where they pipe a download to an interpreter.
    fn piped(&self, budget: &mut RetentionBudget) -> Result<Option<Range<usize>>, ProcessingError>;
}

impl Commands for ActionView {
    type File = String;

    fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    fn files(
        &self,
        call: usize,
        fetches: bool,
        waits: bool,
        budget: &mut RetentionBudget,
    ) -> Result<CallFiles<String>, ProcessingError> {
        CallFiles::read(self, call, fetches, waits, budget)
    }

    fn piped(&self, budget: &mut RetentionBudget) -> Result<Option<Range<usize>>, ProcessingError> {
        piped_execution(self, budget)
    }
}

/// How an action runs what was downloaded.
pub(super) enum Execution {
    /// The command stage that runs a file an earlier command downloaded.
    Stage(usize),
    /// Where the action's own commands pipe a download to an interpreter.
    Pipe(Range<usize>),
}

/// The chains one observation completes.
pub(super) struct Linked<'a> {
    pub(super) completed: Vec<Completed<'a>>,
    pub(super) execution: Option<(&'a RuleV1CompatibilityModifier, Execution)>,
    /// The points of those that repeat a chain, see
    /// [`super::ActionFinding::repeated_chain_points`].
    pub(super) repeated: u64,
    /// See [`super::ActionFinding::remainder`].
    pub(super) remainder: Option<ActionRemainder>,
}

/// The starts of a declared link that no link used up so far.
type Starts = BTreeSet<(usize, usize)>;

/// A first step that a chain used up.
#[derive(Clone)]
enum Used {
    /// Of the sequence at this place, and when it was.
    Step(usize, usize, OffsetDateTime),
    Download(ExecutedDownload),
}

/// The links of one session so far.
#[derive(Clone)]
pub(super) struct Links<'a, F> {
    export: &'a RuleV1CompatibilityExport,
    modifiers: ModifierGroups<'a>,
    /// Whether some modifier needs only what one action matched.
    same_action: bool,
    /// What the artifact-linked modifier scores.
    artifact_score: u64,
    /// The rule IDs and categories a declared link names.
    named: (BTreeSet<&'a str>, BTreeSet<&'a str>),
    /// A call that did not run leaves its first steps, and any call those of a
    /// declared link. What each chain has left when every call uses its first step
    /// up is searched beside it: a chain that links only with a step that was left
    /// is a repeat.
    keeps_steps: bool,
    sequences: Vec<(
        &'a RuleV1CompatibilityModifier,
        Sequence<'a>,
        Option<Sequence<'a>>,
    )>,
    steps: Steps,
    downloads: Downloads<F>,
    search: SearchWork,
    starts: Vec<(Starts, Option<Starts>)>,
    /// What calls that have not finished yet use up, by where they do. Until then it
    /// is used up for other records of that call alone, which share the place.
    waiting: BTreeMap<usize, Vec<Used>>,
}

impl<'a, F: Name> Links<'a, F> {
    pub(super) fn new(
        export: &'a RuleV1CompatibilityExport,
        bundled: &BundledProfiles,
        options: &DetailedEvaluationOptions,
    ) -> Self {
        let modifiers = ModifierGroups::new(export);
        let window = time::Duration::seconds(ACTION_CHAIN_WINDOW_SECONDS as i64);
        let mut named = (BTreeSet::new(), BTreeSet::new());
        for (modifier, _) in &modifiers.declared {
            named
                .0
                .extend(modifier.when_all_rule_ids.iter().map(String::as_str));
            named
                .1
                .extend(modifier.when_all_categories.iter().map(String::as_str));
        }
        let keeps_steps = options.chains_need_results;
        let start = (Starts::new(), keeps_steps.then(Starts::new));
        let starts = vec![start; modifiers.declared.len()];
        Self {
            export,
            same_action: export
                .modifiers()
                .iter()
                .any(|modifier| matches!(ModifierKind::of(modifier), ModifierKind::SameAction)),
            artifact_score: modifiers
                .artifact
                .map_or(0, |modifier| linked_score(modifier, bundled, options)),
            named,
            keeps_steps,
            sequences: modifiers
                .sequences
                .iter()
                .map(|&modifier| {
                    let sequence = || Sequence::new(modifier, window);
                    (modifier, sequence(), keeps_steps.then(sequence))
                })
                .collect(),
            modifiers,
            steps: Steps::default(),
            downloads: Downloads::counting(keeps_steps),
            search: SearchWork::default(),
            starts,
            waiting: BTreeMap::new(),
        }
    }

    /// Whether links depend on tool-call positions.
    pub(super) fn reads_calls(&self) -> bool {
        !self.modifiers.declared.is_empty()
    }

    /// Adds the next observation, which matched the rules `ids` of `categories`,
    /// and gives the chains it completes.
    pub(super) fn follow(
        &mut self,
        place: Place,
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        commands: &impl Commands<File = F>,
        budget: &mut RetentionBudget,
    ) -> Result<Linked<'a>, ProcessingError> {
        while let Some(first) = self.waiting.first_entry() {
            if *first.key() > place.index {
                break;
            }
            for used in first.remove() {
                self.take(&used);
            }
        }
        let own = place.used_from.and_then(|from| self.waiting.remove(&from));
        let mut used = own.unwrap_or_default();
        let mut taken = Vec::with_capacity(used.len());
        for used in &used {
            taken.push(self.take(used));
        }
        // Also after an error, which the next call does not have.
        let linked = self.link(place, ids, categories, commands, &mut used, budget);
        // What another call used up meanwhile stays so.
        for (used, _) in used.iter().zip(taken).filter(|(_, taken)| *taken) {
            match used {
                Used::Step(at, step, time) => self.sequences[*at].1.put_back(*step, *time),
                Used::Download(executed) => self.downloads.put_back(executed),
            }
        }
        if let Some(from) = place.used_from.filter(|_| !used.is_empty()) {
            let steps = used.len();
            self.waiting.insert(from, used);
            // Whichever observation takes them later does not pay for this one.
            budget.charge(steps)?;
        }
        linked
    }

    /// Uses a first step up, and says whether it was still there.
    fn take(&mut self, used: &Used) -> bool {
        match used {
            Used::Step(at, step, _) => self.sequences[*at].1.take(*step),
            Used::Download(executed) => self.downloads.take(executed),
        }
    }

    fn link(
        &mut self,
        place: Place,
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        commands: &impl Commands<File = F>,
        used: &mut Vec<Used>,
        budget: &mut RetentionBudget,
    ) -> Result<Linked<'a>, ProcessingError> {
        let Place { index, time, .. } = place;
        let time = time.filter(|_| place.scoped);
        let now = place.used_from.is_some_and(|from| from <= index);
        let later = place.used_from.is_some() && !now;
        let mut completed = Vec::new();
        let mut execution = None;
        let mut repeated = 0;
        let sequence_candidate = self.modifiers.sequences.iter().any(|m| {
            m.when_all_categories
                .iter()
                .any(|category| categories.contains(category))
                || m.when_all_rule_ids.iter().any(|id| ids.contains(id))
        });
        if let Some(time) = time.filter(|_| sequence_candidate) {
            for (at, (modifier, sequence, once)) in self.sequences.iter_mut().enumerate() {
                let search = &mut self.search;
                let mut complete = |sequence: &mut Sequence<'_>, uses_up| {
                    sequence.complete((index, time), ids, categories, uses_up, search, budget)
                };
                let first = match once {
                    Some(once) => complete(once, true)?.is_some(),
                    None => true,
                };
                if let Some(support) = complete(sequence, now)? {
                    if later && let Some(time) = sequence.time(support[0]) {
                        used.push(Used::Step(at, support[0], time));
                    }
                    if !first {
                        repeated += modifier.score;
                    }
                    completed.push(Completed {
                        modifier,
                        score: modifier.score,
                        support,
                    });
                }
            }
        }
        if place.scoped {
            repeated += self.follow_declared(place, ids, categories, &mut completed, budget)?;
        }
        // This specialized owner is the only artifact-link reader. Unknown syntax,
        // absent source time, and unscoped observations cannot arm a timed link.
        if let Some(time) = time.filter(|_| !commands.is_empty()) {
            let fetches = ids.contains("network.download");
            let files = commands.files(index, fetches, self.downloads.wait(time), budget)?;
            self.downloads.save(&files, (index, time));
            if let Some(modifier) = self.modifiers.artifact {
                let at = (index, time);
                let executed = self.downloads.executed(&files.runs, at, budget)?;
                let pipe = if fetches {
                    commands.piped(budget)?
                } else {
                    None
                };
                if executed.is_some() || pipe.is_some() {
                    let mut support = vec![index];
                    if let Some(executed) = &executed {
                        let first = self
                            .downloads
                            .first_time(executed, &files.runs, at, budget)?;
                        if !first && pipe.is_none() {
                            repeated += self.artifact_score;
                        }
                        if now {
                            self.downloads.take(executed);
                        }
                        support.push(executed.observation);
                    }
                    support.sort_unstable();
                    support.dedup();
                    completed.push(Completed {
                        modifier,
                        score: self.artifact_score,
                        support,
                    });
                    execution = executed
                        .map(|executed| {
                            let stage = executed.stage;
                            if later && executed.plain {
                                used.push(Used::Download(executed));
                            }
                            Execution::Stage(stage)
                        })
                        .or(pipe.map(Execution::Pipe))
                        .map(|execution| (modifier, execution));
                }
            }
        }
        // Rule-ID-only modifiers retain their effective same-action predicates.
        if self.same_action {
            let atomic = ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
            completed.extend(
                self.export
                    .triggered_modifiers(&atomic)
                    .into_iter()
                    .filter(|m| matches!(ModifierKind::of(m), ModifierKind::SameAction))
                    .map(|modifier| Completed {
                        modifier,
                        score: modifier.score,
                        support: Vec::new(),
                    }),
            );
        }
        Ok(Linked {
            completed,
            execution,
            repeated,
            remainder: None,
        })
    }

    /// Declared links: steps within the link's calls, by call position. An
    /// observation no link names is a step of none. Gives the points of those that
    /// repeat one.
    fn follow_declared(
        &mut self,
        place: Place,
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        completed: &mut Vec<Completed<'a>>,
        budget: &mut RetentionBudget,
    ) -> Result<u64, ProcessingError> {
        fn within<'s>(names: &'s BTreeSet<String>, named: &BTreeSet<&str>) -> Vec<&'s str> {
            let names = names.iter().map(String::as_str);
            names.filter(|name| named.contains(name)).collect()
        }
        let ids = within(ids, &self.named.0);
        let categories = within(categories, &self.named.1);
        if ids.is_empty() && categories.is_empty() {
            return Ok(0);
        }
        let mut repeated = 0;
        let key = (place.call, place.index);
        self.steps.insert(key, place.time, &ids, &categories);
        let declared = self.modifiers.declared.iter().zip(&mut self.starts);
        for (&(modifier, link), (starts, once)) in declared {
            if super::super::modifier_link::starts(modifier, &ids, &categories) {
                starts.insert(key);
                once.iter_mut().for_each(|once| _ = once.insert(key));
            }
            let (steps, search) = (&self.steps, &mut self.search);
            let mut linked =
                |starts: &Starts| support(modifier, link, steps, key, starts, search, budget);
            let Some(support) = linked(starts)? else {
                continue;
            };
            let first = match once {
                Some(once) => linked(once)?.is_some_and(|first| once.remove(&first[0])),
                None => true,
            };
            if !first {
                repeated += modifier.score;
            }
            if !self.keeps_steps {
                starts.remove(&support[0]);
            }
            let mut support = support.iter().map(|key| key.1).collect::<Vec<_>>();
            support.sort_unstable();
            support.dedup();
            completed.push(Completed {
                modifier,
                score: modifier.score,
                support,
            });
        }
        Ok(repeated)
    }
}

/// The links of one session and, from the first match of a rule that is set apart
/// ([`DetailedEvaluationOptions::set_apart`]), those it has without these rules.
pub(super) struct SessionLinks<'a, F> {
    all: Links<'a, F>,
    set_apart: &'a BTreeSet<String>,
    without: Option<Links<'a, F>>,
}

impl<'a, F: Name> SessionLinks<'a, F> {
    pub(super) fn new(
        export: &'a RuleV1CompatibilityExport,
        bundled: &BundledProfiles,
        options: &'a DetailedEvaluationOptions,
    ) -> Self {
        Self {
            all: Links::new(export, bundled, options),
            set_apart: &options.set_apart,
            without: None,
        }
    }

    pub(super) fn reads_calls(&self) -> bool {
        self.all.reads_calls()
    }

    /// [`Links::follow`] for an observation that matched `rules`, whose IDs and
    /// categories are `ids` and `categories`.
    pub(super) fn follow(
        &mut self,
        place: Place,
        (ids, categories): (&BTreeSet<String>, &BTreeSet<String>),
        rules: impl Iterator<Item = &'a RuleV1CompatibilityRule> + Clone,
        commands: &impl Commands<File = F>,
        budget: &mut RetentionBudget,
    ) -> Result<Linked<'a>, ProcessingError> {
        // Until then both have the same links.
        if self.without.is_none() && !self.set_apart.is_disjoint(ids) {
            self.without = Some(self.all.clone());
        }
        let mut linked = self.all.follow(place, ids, categories, commands, budget)?;
        if let Some(without) = &mut self.without {
            let rules = rules.filter(|rule| !self.set_apart.contains(&rule.id));
            let kept = rules.clone().map(|rule| rule.id.clone()).collect();
            let categories = rules.clone().map(|rule| rule.category.clone()).collect();
            let other = without.follow(place, &kept, &categories, commands, budget)?;
            // A chain that a rule set apart completed earlier, and used up the first step
            // of, is still open without that rule. The action completes it again.
            for done in &other.completed {
                let id = &done.modifier.id;
                if !linked.completed.iter().any(|done| done.modifier.id == *id) {
                    linked.repeated += done.score;
                    linked.completed.push(done.clone());
                }
            }
            linked.remainder = Some(remainder(&linked, &other, ids, rules));
        }
        Ok(linked)
    }
}

/// What is left of an action that completes `all` with every rule and `without` with
/// `rules` alone. `all` has every chain of `without`, so this is never more than the
/// action.
fn remainder<'a>(
    all: &Linked<'a>,
    without: &Linked<'a>,
    ids: &BTreeSet<String>,
    rules: impl Iterator<Item = &'a RuleV1CompatibilityRule>,
) -> ActionRemainder {
    let chains = |linked: &Linked<'a>| {
        let completed = linked.completed.iter();
        completed
            .map(|done| (done.modifier.id.as_str(), done.score))
            .collect::<BTreeMap<_, _>>()
    };
    let all_chains = chains(all);
    let mut kept = chains(without);
    let chain_points = kept.values().sum::<u64>();
    kept.extend(rules.map(|rule| (rule.id.as_str(), rule.score)));
    ActionRemainder {
        score: kept.values().sum(),
        repeated_chain_points: without.repeated.min(chain_points),
        left_out: ids
            .iter()
            .map(String::as_str)
            .chain(all_chains.into_keys())
            .filter(|id| !kept.contains_key(id))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

#[cfg(test)]
mod tests;
