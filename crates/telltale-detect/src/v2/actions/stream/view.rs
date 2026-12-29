//! One session of a streamed source, as what decides and reports it reads it.
use super::super::report_processes;
use super::*;
use crate::v2::SelectorId;
use crate::v2::modifier_link::Calls;
use crate::v2::process_chain::ReportedChains;
use crate::v2::related::batches;
use crate::v2::rule_v1::{
    FieldEvidence, Material, ReadSession, RuleV1MatchEvidence, evidence_from,
};
use crate::v2::session::{ProcessRules, SourceSession};
use std::cell::Cell;

pub(super) struct View<'s, 'a> {
    /// The session's number in the store.
    pub(super) number: usize,
    pub(super) store: &'s Store<'a>,
    /// Its observations in order.
    pub(super) ordered: &'s [u32],
    pub(super) session_id: Option<&'s CorrelationId>,
    /// Neighbors that were sanitized for one record and may be shown by the next.
    pub(super) cache: RefCell<SanitizedTexts>,
    /// Reports that lack a neighbor whose text is held no longer.
    pub(super) missing: Cell<usize>,
}

#[derive(Default)]
pub(super) struct SanitizedTexts {
    texts: HashMap<u32, String>,
    bytes: usize,
}

impl<'s, 'a> View<'s, 'a> {
    pub(super) fn fact(&self, index: usize) -> &'s Fact {
        self.store.facts.get(self.ordered[index] as usize)
    }

    fn kept(&self, index: usize) -> Option<&'s Kept> {
        self.store.kept.get(&self.ordered[index])
    }

    /// The hash of what a match of `selector` is about, or `None` without text.
    pub(super) fn hash(&self, index: usize, selector: SelectorId) -> Option<String> {
        let field = Unheld::field(selector);
        let mut hashes = self.store.hashes.of(self.ordered[index], |hash| hash.0);
        let hash = hashes.find(|(_, own, _)| *own == field);
        hash.map(|(_, _, hash)| hex::encode(hash))
    }

    pub(super) fn records_missing_context(&self) -> usize {
        self.missing.get()
    }

    /// The action's replay identity, unless another action has it too.
    pub(super) fn replay_identity(&self, index: usize) -> Option<String> {
        let fact = self.fact(index);
        let replay = fact.replay().filter(|_| !fact.has(Fact::REPEATED))?;
        Some(format!("replay:v1:sha256:{}", hex::encode(replay)))
    }

    /// What a record shows of the action's text, if that is still held.
    pub(super) fn action_text(&self, act: &Act<'a>) -> Option<HeldText<'s, 'a>> {
        let kept = self.kept(act.index())?;
        let execution = act
            .linked
            .as_ref()
            .and_then(|linked| linked.execution.as_ref());
        let link = match execution {
            None => None,
            Some((modifier, execution)) => {
                let command = kept.command.as_ref()?;
                let span = match execution {
                    Execution::Stage(stage) => {
                        let mut stages = command.stages.iter();
                        stages.find(|(own, _)| *own as usize == *stage)?.1.clone()
                    }
                    Execution::Pipe(_) => command.pipe.clone()?,
                };
                Some((*modifier, &command.view, span))
            }
        };
        let action = kept.action.as_ref();
        (action.is_some() || act.shape.rules.is_empty()).then_some(HeldText { action, link })
    }

    pub(super) fn report_processes(
        &self,
        chains: ReportedChains<'_>,
        options: &DetailedEvaluationOptions,
        budget: &mut RetentionBudget,
    ) -> Result<(Vec<ActionFinding>, usize), ProcessingError> {
        if chains.results.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let ids = chains
            .results
            .iter()
            .flat_map(|result| result.observation_ids());
        let ids = ids
            .map(|id| digest_of(id))
            .collect::<Result<HashSet<_>, _>>()?;
        let places = (0..self.ordered.len())
            .map(|index| (self.fact(index).id, index))
            .filter(|(id, _)| ids.contains(id))
            .collect::<HashMap<_, _>>();
        let place = |id: &str| places.get(&digest_of(id).ok()?).copied();
        let mut session = self;
        report_processes(chains, &place, &mut session, options, budget)
    }
}

impl ReadSession for View<'_, '_> {
    fn length(&self) -> usize {
        self.ordered.len()
    }

    fn call_positions(&self, _: &mut RetentionBudget) -> Result<Vec<usize>, ProcessingError> {
        let mut calls = Calls::default();
        let places = (0..self.length()).map(|index| calls.place(self.fact(index).call()));
        Ok(places.collect())
    }

    fn time(
        &self,
        occurrence: usize,
        _: &mut RetentionBudget,
    ) -> Result<Option<OffsetDateTime>, ProcessingError> {
        Ok(self.fact(occurrence).time())
    }

    fn call_batches(
        &self,
        _: &mut RetentionBudget,
    ) -> Result<Vec<(usize, usize)>, ProcessingError> {
        batches((0..self.length()).map(|index| Ok(self.fact(index).call_record())))
    }

    fn step(
        &self,
        occurrence: usize,
        _: &mut RetentionBudget,
    ) -> Result<(String, ShortHash), ProcessingError> {
        let mut steps = self.store.steps.of(self.ordered[occurrence], |step| step.0);
        let (_, text) = steps.next().ok_or(ProcessingError::Evaluation)?;
        Ok((self.fact(occurrence).observation_id(), *text))
    }

    fn download_runs(
        &self,
        most: usize,
        uses_up: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Vec<usize>>, ProcessingError> {
        let read = |index: usize, _: &mut RetentionBudget| {
            let fact = self.fact(index);
            let commands = FactCommands {
                at: self.ordered[index],
                fact,
                files: &self.store.files,
            };
            Ok(fact.runs_commands().then(|| (commands, fact.time())))
        };
        runs_of_downloads(self.length(), read, most, uses_up, budget)
    }

    fn evidence(
        &self,
        rule_id: &str,
        at: (usize, usize),
        matched: Unheld,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<RuleV1MatchEvidence>, ProcessingError> {
        // A match whose text is held no longer counts as left out.
        let Some(kept) = self.kept(at.0) else {
            return Ok(Vec::new());
        };
        let id = self.fact(at.0).observation_id();
        let observed = (id.as_str(), kept.time.as_deref());
        let material = &mut Material::default();
        evidence_from(
            rule_id,
            observed,
            at,
            matched,
            budget,
            material,
            |selector, budget| {
                let field = Unheld::field(selector);
                let Some(kept) = kept.fields.iter().find(|kept| kept.field == field) else {
                    return Ok(None);
                };
                budget.charge(kept.text.len())?;
                Ok(self.hash(at.0, selector).map(|hash| FieldEvidence {
                    text: kept.text.to_string(),
                    hash,
                    is_withheld: kept.is_withheld,
                }))
            },
        )
    }
}

impl SourceSession for View<'_, '_> {
    fn session_id(&self) -> Option<&CorrelationId> {
        self.session_id
    }

    fn shown_matches(
        &self,
        _: ProcessRules<'_>,
        index: usize,
        wanted: &BTreeSet<usize>,
        _: &mut RetentionBudget,
    ) -> Result<Vec<(usize, ShownMatch)>, ProcessingError> {
        let chains = self.kept(index).into_iter().flat_map(|kept| &kept.chains);
        let wanted = chains.filter(|(place, _)| wanted.contains(place));
        Ok(wanted
            .map(|(place, shown)| (*place, shown.clone().moved_to(index)))
            .collect())
    }

    fn process_findings(
        &self,
        chains: ReportedChains<'_>,
        options: &DetailedEvaluationOptions,
        budget: &mut RetentionBudget,
    ) -> Result<(Vec<ActionFinding>, usize), ProcessingError> {
        self.report_processes(chains, options, budget)
    }
}

impl ReportedSession for &View<'_, '_> {
    fn subject(&self, index: usize) -> Result<Subject<'_>, ProcessingError> {
        let kept = self.kept(index).ok_or(ProcessingError::Evaluation)?;
        Ok(Subject {
            observation_id: self.fact(index).observation_id().into(),
            kind: kept.kind,
            stage: kept.stage,
            tool_name: kept.tool.as_deref(),
            session_id: self.session_id.map(CorrelationId::value),
            occurred_at: kept.time.as_deref(),
        })
    }

    fn observation_id(&self, index: usize) -> Result<ObservationId, ProcessingError> {
        ObservationId::new(self.fact(index).observation_id())
            .map_err(|_| ProcessingError::Evaluation)
    }

    fn context(
        &mut self,
        index: usize,
        options: &ContextOptions,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionContextEntry>, ProcessingError> {
        let mut entries = Vec::new();
        if self.session_id.is_none() {
            return Ok(entries);
        }
        let start = index.saturating_sub(options.before);
        let end = (index + options.after + 1).min(self.ordered.len());
        let mut whole = true;
        for neighbor in (start..end).filter(|neighbor| *neighbor != index) {
            if !self.fact(neighbor).has(Fact::SHOWN) {
                continue;
            }
            let at = self.ordered[neighbor];
            let (text, redacted_text) = match self.store.neighbors.get(&at) {
                Some(neighbor) => (&neighbor.text, neighbor.text.text.to_string()),
                None => match self.store.texts.get(at) {
                    Some(text) => (text, self.sanitized(at, text, budget)?),
                    None => {
                        whole = false;
                        continue;
                    }
                },
            };
            entries.push(ActionContextEntry {
                offset: neighbor as i32 - index as i32,
                kind: text.kind,
                stage: text.stage,
                occurred_at: text.time.as_deref().map(str::to_owned),
                tool_name: text.tool.as_deref().map(terminal_tool_label),
                redacted_text,
            });
        }
        if !whole {
            self.missing.set(self.missing.get() + 1);
        }
        Ok(entries)
    }
}

impl View<'_, '_> {
    fn sanitized(
        &self,
        at: u32,
        text: &RawText,
        budget: &mut RetentionBudget,
    ) -> Result<String, ProcessingError> {
        if let Some(text) = self.cache.borrow().texts.get(&at) {
            return Ok(text.clone());
        }
        budget.charge(text.text.len())?;
        let tokenized = budget.tokenized;
        let shown = sanitized_context(&text.text, tokenized, &mut |bytes| budget.charge(bytes))?;
        let mut cache = self.cache.borrow_mut();
        if cache.bytes > NeighborTexts::MAX_BYTES {
            *cache = SanitizedTexts::default();
        }
        cache.bytes += crate::v2::retention::ITEM_BYTES + shown.len();
        cache.texts.insert(at, shown.clone());
        Ok(shown)
    }
}

/// What is held of an action's text.
pub(super) struct HeldText<'s, 'a> {
    action: Option<&'s HeldAction>,
    link: Option<(
        &'a RuleV1CompatibilityModifier,
        &'s ActionView,
        Range<usize>,
    )>,
}

impl ActionText for HeldText<'_, '_> {
    fn evidence(
        &mut self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionEvidence>, ProcessingError> {
        let mut evidence = self
            .action
            .map_or_else(Vec::new, |action| action.evidence.clone());
        if let Some((modifier, view, span)) = &self.link {
            let span = trimmed(view.text("command"), span.clone());
            let names = FarNames::default();
            let id = &modifier.id;
            let shown = ActionEvidence::new("command", id, view, None, Some(span), &names, budget)?;
            evidence.push(shown);
        }
        Ok(evidence)
    }

    fn destinations(
        &mut self,
        _: &mut RetentionBudget,
    ) -> Result<DestinationFacts, ProcessingError> {
        let action = self.action.and_then(|action| action.destinations.clone());
        action.ok_or(ProcessingError::Evaluation)
    }
}
