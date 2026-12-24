//! The chains a session's actions complete, followed one observation at a time
//! in session order. It reads what rules matched and which files commands
//! download and run, never the text these were found in.
use super::downloads::Downloads;
use super::{
    ACTION_CHAIN_WINDOW_SECONDS, ActionView, BundledProfiles, Completed, DetailedEvaluationOptions,
    ModifierGroups, ModifierKind, downloaded_artifacts, linked_score, piped_execution,
};
use crate::v2::modifier_link::{SearchWork, Sequence, Steps, support};
use crate::v2::session::{ProcessingError, RetentionBudget};
use std::collections::BTreeSet;
use std::ops::Range;
use telltale_rules::{RuleV1CompatibilityExport, RuleV1CompatibilityModifier};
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
}

/// What an observation's commands do with files, each asked for only when a
/// link can depend on it.
pub(super) trait Commands {
    /// What tells files apart.
    type File: Ord + Clone;

    fn is_empty(&self) -> bool;

    /// The files they download, `-` left out, each with its command stage.
    fn downloads(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(Self::File, usize)>, ProcessingError>;

    /// The files they run, each with its command stage, in stage order.
    fn runs(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(usize, Self::File)>, ProcessingError>;

    /// Where they pipe a download to an interpreter.
    fn piped(&self, budget: &mut RetentionBudget) -> Result<Option<Range<usize>>, ProcessingError>;
}

impl Commands for ActionView {
    type File = String;

    fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    fn downloads(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(String, usize)>, ProcessingError> {
        let mut files = downloaded_artifacts(&self.commands, budget)?;
        files.retain(|(file, _)| file != "-");
        Ok(files)
    }

    fn runs(&self, budget: &mut RetentionBudget) -> Result<Vec<(usize, String)>, ProcessingError> {
        super::downloads::executed_files(&self.commands, budget)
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
}

/// The links of one session so far.
pub(super) struct Links<'a, F> {
    export: &'a RuleV1CompatibilityExport,
    modifiers: ModifierGroups<'a>,
    /// Whether some modifier needs only what one action matched.
    same_action: bool,
    /// What the artifact-linked modifier scores.
    artifact_score: u64,
    /// The rule IDs and categories a declared link names.
    named: (BTreeSet<&'a str>, BTreeSet<&'a str>),
    sequences: Vec<(&'a RuleV1CompatibilityModifier, Sequence<'a>)>,
    steps: Steps,
    downloads: Downloads<F>,
    search: SearchWork,
    /// The starts of each declared link that completed none so far.
    starts: Vec<BTreeSet<(usize, usize)>>,
}

impl<'a, F: Ord + Clone> Links<'a, F> {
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
        let starts = vec![BTreeSet::new(); modifiers.declared.len()];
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
            sequences: modifiers
                .sequences
                .iter()
                .map(|&modifier| (modifier, Sequence::new(modifier, window)))
                .collect(),
            modifiers,
            steps: Steps::default(),
            downloads: Downloads::default(),
            search: SearchWork::default(),
            starts,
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
        let Place { index, time, .. } = place;
        let time = time.filter(|_| place.scoped);
        let mut completed = Vec::new();
        let mut execution = None;
        let sequence_candidate = self.modifiers.sequences.iter().any(|m| {
            m.when_all_categories
                .iter()
                .any(|category| categories.contains(category))
                || m.when_all_rule_ids.iter().any(|id| ids.contains(id))
        });
        if let Some(time) = time.filter(|_| sequence_candidate) {
            for (modifier, sequence) in &mut self.sequences {
                let linked =
                    sequence.complete(index, time, ids, categories, &mut self.search, budget)?;
                if let Some(support) = linked {
                    completed.push(Completed {
                        modifier,
                        score: modifier.score,
                        support,
                    });
                }
            }
        }
        if place.scoped {
            self.follow_declared(place, ids, categories, &mut completed, budget)?;
        }
        // This specialized owner is the only artifact-link reader. Unknown syntax,
        // absent source time, and unscoped observations cannot arm a timed link.
        if let Some(time) = time.filter(|_| !commands.is_empty()) {
            let downloads = ids.contains("network.download");
            if downloads {
                for (file, stage) in commands.downloads(budget)? {
                    // Two readings of one stage are one download.
                    if !self.downloads.just_added(&file, index) {
                        self.downloads.add(file, time, index, stage);
                    }
                }
            }
            if let Some(modifier) = self.modifiers.artifact {
                let executed = self
                    .downloads
                    .executed(&commands.runs(budget)?, index, time);
                let pipe = if downloads {
                    commands.piped(budget)?
                } else {
                    None
                };
                if executed.is_some() || pipe.is_some() {
                    let mut support = vec![index];
                    if let Some(executed) = &executed {
                        self.downloads.take(executed);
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
                        .map(|executed| Execution::Stage(executed.stage))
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
        })
    }

    /// Declared links: steps within the link's calls, by call position. An
    /// observation no link names is a step of none.
    fn follow_declared(
        &mut self,
        place: Place,
        ids: &BTreeSet<String>,
        categories: &BTreeSet<String>,
        completed: &mut Vec<Completed<'a>>,
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        fn within<'s>(names: &'s BTreeSet<String>, named: &BTreeSet<&str>) -> Vec<&'s str> {
            let names = names.iter().map(String::as_str);
            names.filter(|name| named.contains(name)).collect()
        }
        let ids = within(ids, &self.named.0);
        let categories = within(categories, &self.named.1);
        if ids.is_empty() && categories.is_empty() {
            return Ok(());
        }
        let key = (place.call, place.index);
        self.steps.insert(key, place.time, &ids, &categories);
        for (&(modifier, link), starts) in self.modifiers.declared.iter().zip(&mut self.starts) {
            if super::super::modifier_link::starts(modifier, &ids, &categories) {
                starts.insert(key);
            }
            let steps = &self.steps;
            let Some(linked) =
                support(modifier, link, steps, key, starts, &mut self.search, budget)?
            else {
                continue;
            };
            starts.remove(&linked[0]);
            let mut support = linked.iter().map(|key| key.1).collect::<Vec<_>>();
            support.sort_unstable();
            support.dedup();
            completed.push(Completed {
                modifier,
                score: modifier.score,
                support,
            });
        }
        Ok(())
    }
}
