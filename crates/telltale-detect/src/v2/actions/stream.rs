//! Evaluates a source whose observations are not held: what reads their text
//! runs while an observation is here, and a fact of fixed size stays of it.
//! Once the last one was read, the facts are put in session order and the same
//! code decides them that decides a source held whole
//! ([`crate::v2::session::evaluate_source`]).
//!
//! What a report may show of a match is built when it is read. Most of it can
//! be let go again before the end, because a match that is not shown among those
//! read so far is not shown among more of them; see [`SourceStream::let_go`].
mod facts;
mod held;
mod view;

use self::facts::*;
use self::held::*;
use self::view::View;
use super::links::SessionLinks;
use super::*;
use crate::process_chain::ProcessChainConfig;
use crate::v2::RuleV1CompatibilityPlan;
use crate::v2::control::ScanStop;
use crate::v2::process_chain::{
    ChainMatch, MatchReader, ProcessChainSessionEvaluation, ShownMatch, WorkingMatch,
    session_config, shown_matches,
};
use crate::v2::rule_v1::{
    RuleTallies, RuleV1SessionEvaluation, ShortHash, Unheld, evidence_material, step_text,
};
use crate::v2::session::{
    CanonicalSessionEvaluation, CanonicalSourceEvaluation, EvaluationWorkBudget, SessionRead,
    SessionSummary, SourceIdentity, SourceOutcome, VisibilityLimit, adapter_type, processing_error,
};
use crate::v2::tokenization::{CompiledTokenization, SourceTokens, TokenizedObservations};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::clients::ClientId;

/// A source an observation at a time.
pub struct SourceStream<'a> {
    client: ClientId,
    source_id: String,
    instance: CorrelationId,
    adapter: &'static str,
    rules: &'a RuleV1CompatibilityPlan,
    process: Option<(&'a CompiledProcessChainRules, &'a ProcessChainConfig)>,
    detailed: Option<&'a DetailedEvaluationOptions>,
    evaluator: Option<ActionEvaluator<'a>>,
    tokenization: Option<&'a CompiledTokenization>,
    work: EvaluationWorkBudget,
    budget: RetentionBudget,
    limits: HeldLimits,
    reads: Reads,
    chains: Option<MatchReader<'a>>,
    /// The work reading process chains took.
    chain_work: usize,
    /// Whether their matches have no room left, after which none is read.
    chains_full: bool,
    store: Store<'a>,
    index: HashMap<(bool, String), u32>,
    /// The next observations, which are read together.
    batch: Vec<CanonicalObservationV2>,
    batch_bytes: usize,
    /// How many observations with something held make [`Self::let_go`] run.
    let_go_at: usize,
    /// How many bytes of it do.
    let_go_bytes: usize,
    /// Limits of observations without a session that nothing matched.
    unscoped_limits: Vec<VisibilityLimit>,
    failed: Option<ProcessingError>,
    stopped: Option<ScanStop>,
}

/// What a [`SourceStream`] evaluates, and with what.
#[derive(Clone, Copy)]
pub struct StreamedSource<'a> {
    pub client: ClientId,
    pub source_id: &'a str,
    pub source_instance: &'a CorrelationId,
    pub rules: &'a RuleV1CompatibilityPlan,
    pub process: Option<(&'a CompiledProcessChainRules, &'a ProcessChainConfig)>,
    /// With action findings, as for `evaluate_source_with_options`.
    pub detailed: Option<&'a DetailedEvaluationOptions>,
    /// Evaluates tokenized copies of the observations, which it makes itself.
    pub tokenization: Option<&'a CompiledTokenization>,
}

/// A streamed source's evaluation.
pub struct StreamedEvaluation {
    pub evaluation: CanonicalSourceEvaluation,
    /// How many observations some rule did not read, because the source ran out
    /// of work or holds more than is evaluated. Of a stopped source this and what
    /// follows is only of the sessions it finished.
    pub unevaluated_observations: usize,
    /// The first native records they are of.
    pub unevaluated: Vec<UnevaluatedPlace>,
    /// How many more records there are.
    pub unlisted_records: usize,
}

/// Where an observation some rule did not read is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnevaluatedPlace {
    pub session_id: Option<String>,
    /// The place its native record is known by in the source.
    pub source_sequence: Option<u64>,
}

/// What has to be read of commands for the links of the rules.
struct Reads {
    /// Whether some modifier needs a download that runs.
    downloads: bool,
    /// Whether a declared link names the shell rule or its category.
    shell_links: bool,
}

/// An observation of the batch that is being read.
struct Begun<'o> {
    o: &'o CanonicalObservationV2,
    at: u32,
    fact: Fact,
    /// The session of one without any.
    unscoped: Option<Session>,
    /// The rules that matched it, with the selectors each matched.
    matched: Vec<(usize, u16)>,
    /// Whether the source had work left to read all of it.
    read: bool,
    kept: Kept,
}

/// Raw observations read together.
const BATCH_BYTES: usize = 256 * 1024;

impl<'a> SourceStream<'a> {
    /// `work` has the bounds of the source, whose size is known. Its output is
    /// limited: a source read this way does not fail for what it would show.
    pub fn new(
        source: StreamedSource<'a>,
        work: &EvaluationWorkBudget,
    ) -> Result<Self, ProcessingError> {
        let StreamedSource {
            client,
            source_id,
            source_instance: instance,
            rules,
            process,
            detailed,
            tokenization,
        } = source;
        if let Some(options) = detailed {
            options.validate()?;
        }
        RetentionBudget::validate_text(instance.value())?;
        let work = work.share().limiting_output();
        let export = rules.action_export();
        let mut budget = work.retention(tokenization.is_some(), source_id, Some(instance))?;
        budget.control(Some(&work));
        budget.action_patterns = crate::v2::session::pattern_weights(export);
        let shell = export
            .rules()
            .iter()
            .find(|rule| rule.id == crate::v2::rule_v1::SHELL_RULE);
        let names_shell = |modifier: &RuleV1CompatibilityModifier| {
            shell.is_some_and(|shell| {
                modifier.when_all_rule_ids.contains(&shell.id)
                    || modifier.when_all_categories.contains(&shell.category)
            })
        };
        let limits = HeldLimits::default();
        Ok(Self {
            client,
            source_id: source_id.to_owned(),
            instance: instance.clone(),
            adapter: adapter_type(client, source_id)?,
            rules,
            process,
            detailed,
            evaluator: detailed
                .map(|options| {
                    let identity = tokenization.map(CompiledTokenization::identity);
                    ActionEvaluator::new(export, &rules.action_rules, options, identity)
                })
                .transpose()?,
            tokenization,
            work,
            budget,
            reads: Reads {
                downloads: export.modifiers().iter().any(linked_modifier),
                shell_links: export
                    .modifiers()
                    .iter()
                    .any(|modifier| modifier.link.is_some() && names_shell(modifier)),
            },
            chains: process.map(|(rules, config)| {
                MatchReader::new(rules, &config.context, &session_config(config, detailed))
            }),
            chain_work: 0,
            chains_full: false,
            store: Store::new(export.rules().len(), &limits),
            let_go_at: 2 * limits.recent,
            let_go_bytes: limits.bytes,
            limits,
            index: HashMap::new(),
            batch: Vec::new(),
            batch_bytes: 0,
            unscoped_limits: Vec::new(),
            failed: None,
            stopped: None,
        })
    }

    /// The same with other limits, before the first observation is read.
    #[cfg(test)]
    fn holding(mut self, limits: HeldLimits) -> Self {
        self.store = Store::new(self.store.rules, &limits);
        (self.let_go_at, self.let_go_bytes) = (2 * limits.recent, limits.bytes);
        self.limits = limits;
        self
    }

    /// Reads the next observations of the source. A failure is kept for
    /// [`Self::finish`], and nothing is read after it.
    pub fn read(&mut self, observations: Vec<CanonicalObservationV2>) {
        for observation in observations {
            self.batch_bytes += observation.retained_byte_len();
            self.batch.push(observation);
        }
        if self.batch_bytes >= BATCH_BYTES {
            self.read_batch();
        }
    }

    fn read_batch(&mut self) {
        let batch = std::mem::take(&mut self.batch);
        self.batch_bytes = 0;
        if self.failed.is_some() || self.stopped.is_some() {
            return;
        }
        let failed = self.evaluate(&batch).err();
        // After a stop no session can be finished, and nothing more is read. It can
        // fall between two entries of one observation, so what was read of the
        // source is let go, and none of it is reported.
        self.stopped = self.budget.check_stop();
        if self.stopped.is_some() {
            self.store = Store::new(self.store.rules, &self.limits);
            self.index = HashMap::new();
            self.unscoped_limits = Vec::new();
        }
        self.failed = failed.filter(|_| self.stopped.is_none());
    }

    fn evaluate(&mut self, batch: &[CanonicalObservationV2]) -> Result<(), ProcessingError> {
        let Some(compiled) = self.tokenization else {
            return self.observe(batch, None);
        };
        let budget = &mut self.budget;
        let mut free = budget.detached();
        let tokenized = telltale_schema::tokenization::tokenize(
            batch,
            compiled.config(),
            // A source out of work is still read, as far as its accounts go.
            &mut |bytes| budget.charge(bytes).or_else(|_| free.charge(bytes)),
        )?;
        let report = TokenizedObservations {
            compiled,
            report: &tokenized.report,
        };
        let tokens = SourceTokens::new(report, &tokenized.observations)?;
        self.observe(&tokenized.observations, Some(&tokens))
    }

    /// Reads a batch: what the rules say of all of it, then its actions, then its
    /// process chains. Each has tables of its own that fill the processor's cache,
    /// so that taking turns for every observation costs much more.
    fn observe(
        &mut self,
        batch: &[CanonicalObservationV2],
        tokens: Option<&SourceTokens<'_>>,
    ) -> Result<(), ProcessingError> {
        let mut begun = Vec::with_capacity(batch.len());
        for o in batch {
            begun.extend(self.score(o, begun.len(), tokens)?);
        }
        for one in &mut begun {
            self.read_action(one, tokens)?;
        }
        for one in &mut begun {
            self.keep_fields(one)?;
            one.read &= self.read_chains(one.at, one.o, &mut one.kept)?;
        }
        for one in begun {
            self.place(one)?;
        }
        if self.store.kept.len() >= self.let_go_at || self.store.kept_bytes > self.let_go_bytes {
            self.let_go()?;
            let growth = self.limits.recent.max(self.store.facts.len() / 16);
            self.let_go_at = self.store.kept.len() + growth;
            // What stays may be most of it, and is not decided again for little.
            let grown = self.store.kept_bytes + self.limits.bytes / 2;
            self.let_go_bytes = grown.max(self.limits.bytes);
        }
        Ok(())
    }

    /// Reads the rules of an observation, which `before` others of its batch
    /// precede; `None` past what is held.
    fn score<'o>(
        &mut self,
        o: &'o CanonicalObservationV2,
        before: usize,
        tokens: Option<&SourceTokens<'_>>,
    ) -> Result<Option<Begun<'o>>, ProcessingError> {
        if o.source().adapter_id() != self.source_id || o.source().adapter_type() != self.adapter {
            return Err(ProcessingError::InvalidSource);
        }
        if let Some(session_id) = o.session_id() {
            RetentionBudget::validate_text(session_id.value())?;
        }
        let at = self.store.facts.len() + before;
        let room = at < self.limits.observations;
        let Some(number) = self.session_of(o).filter(|_| room) else {
            self.store.pass_over(o);
            return Ok(None);
        };
        let mut unscoped = (number == Fact::NO_SESSION).then(|| Session::new(self.rules));
        let session = match &mut unscoped {
            Some(session) => session,
            None => &mut self.store.sessions[number as usize],
        };
        let (matched, read) = session
            .tallies
            .read(self.rules, o, &mut self.budget, tokens)?;
        Ok(Some(Begun {
            o,
            at: u32::try_from(at).map_err(|_| ProcessingError::Bounds)?,
            fact: Fact::of(o, number)?,
            unscoped,
            matched,
            read,
            kept: Kept::of(o, &mut self.store.tools),
        }))
    }

    /// Puts an observation that was read among the others.
    fn place(&mut self, one: Begun<'_>) -> Result<(), ProcessingError> {
        let Begun {
            o,
            at,
            mut fact,
            unscoped,
            matched,
            read,
            kept,
        } = one;
        if !read {
            self.store.unevaluated.push(at);
        }
        let number = fact.session;
        let mut session = match unscoped {
            Some(session) => session,
            None => std::mem::take(&mut self.store.sessions[number as usize]),
        };
        session.summary.add(fact.order(at), o)?;
        session.imports |= fact.has(Fact::IMPORT);
        let place = session.placed;
        session.placed += 1;
        if kept.shows_context() {
            session.near.push((place, at));
        }
        if number != Fact::NO_SESSION {
            if let Some(options) = self.detailed
                && let Some(text) = RawText::of(o, &options.context)?
            {
                fact.set(Fact::SHOWN);
                self.store.texts.add(at, place, text);
            }
            self.store.sessions[number as usize] = session;
        } else if kept.is_empty() && matched.is_empty() && read {
            // Nothing of it is reported but that it had no session.
            let limits = session.summary.limits(
                self.session_read(false),
                session.tallies.any_not_evaluated(),
            );
            for limit in limits {
                if !self.unscoped_limits.contains(&limit) {
                    self.unscoped_limits.push(limit);
                }
            }
        } else {
            fact.session = self.store.sessions.len() as u32;
            self.store.sessions.push(session);
        }
        self.store.facts.push(fact);
        self.store.keep(at, kept);
        self.store.let_go_texts(self.detailed, &self.budget)
    }

    /// The number of the observation's session, which one without any gets only
    /// once something of it is reported; `None` past the sessions that are held.
    fn session_of(&mut self, o: &CanonicalObservationV2) -> Option<u32> {
        let Some(session) = o.session_id() else {
            let room = self.store.sessions.len() < self.limits.sessions;
            return room.then_some(Fact::NO_SESSION);
        };
        let reported = session.origin() == CorrelationOrigin::SourceReported;
        // The last session is the next one's in nearly every source.
        if let Some((last, _)) = &self.store.last_session
            && *last == *session
        {
            return self.store.last_session.as_ref().map(|(_, number)| *number);
        }
        let sessions = &mut self.store.sessions;
        let number = match self.index.entry((!reported, session.value().to_owned())) {
            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if sessions.len() >= self.limits.sessions {
                    return None;
                }
                sessions.push(Session {
                    id: Some(session.clone()),
                    ..Session::new(self.rules)
                });
                *entry.insert(sessions.len() as u32 - 1)
            }
        };
        self.store.last_session = Some((session.clone(), number));
        Some(number)
    }

    fn session_read(&self, unevaluated: bool) -> SessionRead {
        SessionRead {
            verified: true,
            unevaluated,
            process: self.process.is_some(),
        }
    }

    /// Reads the action an observation is, and the files its commands download
    /// and run. A plain scan needs only the files.
    fn read_action(
        &mut self,
        one: &mut Begun<'_>,
        tokens: Option<&SourceTokens<'_>>,
    ) -> Result<(), ProcessingError> {
        let Begun {
            o,
            at,
            fact,
            read: whole,
            kept,
            ..
        } = one;
        let (o, at) = (*o, *at);
        // What a source held whole reads only of the actions it shows, or of
        // sessions a download was found in, costs the source nothing here.
        let mut free = self.budget.detached();
        let (downloads, limits) = (self.reads.downloads, &self.limits);
        let read_files = |store: &mut Store<'a>, fact: &mut Fact, free: &mut RetentionBudget| {
            if downloads && fact.runs_commands() {
                let view = view(o, free)?;
                return Ok(store.read_files(at, fact, &view, limits, free)?.1);
            }
            Ok(true)
        };
        let Some(evaluator) = &self.evaluator else {
            *whole &= read_files(&mut self.store, fact, &mut free)?;
            return Ok(());
        };
        let read = |budget: &mut RetentionBudget| {
            let view = view(o, budget)?;
            let identity = replay(o, &view, budget)?;
            let matched = evaluator.matched(o, &view, budget, tokens)?;
            Ok((view, identity, matched))
        };
        let mut share = self.budget.own_share(o);
        let Some((view, identity, matched)) = self.budget.own(&mut share, read)? else {
            self.budget.limit_output();
            fact.set(Fact::UNREAD);
            // The rules of the session link them all the same.
            *whole &= read_files(&mut self.store, fact, &mut free)?;
            return Ok(());
        };
        if let Some(identity) = identity {
            fact.set_replay(&identity)?;
        }
        let (pipe, room) = self.store.read_files(at, fact, &view, limits, &mut free)?;
        *whole &= room;
        if fact.has(Fact::COMMANDS) {
            kept.command = self.store.command(at, &view, pipe, &self.limits);
        }
        if !matched.hits.is_empty() {
            let shape = self.store.shape(&matched);
            self.store.acts.push((at, shape));
            kept.action = Some(HeldAction {
                evidence: evidence(&matched.hits, &view, &mut BTreeMap::new(), &mut free)?,
                destinations: matched
                    .ids
                    .contains("exfil.outbound_upload")
                    .then(|| {
                        let credential = &evaluator.rules.native.cloud_credential;
                        destinations(&view, credential, &mut free)
                    })
                    .transpose()?,
            });
        }
        Ok(())
    }

    /// Keeps the matches of the session rules, the hashes that identify what
    /// they are about, and what may be shown of it.
    fn keep_fields(&mut self, one: &mut Begun<'_>) -> Result<(), ProcessingError> {
        let shell = |rule: usize| {
            let rule = &self.rules.action_export().rules()[rule];
            rule.id == crate::v2::rule_v1::SHELL_RULE
        };
        let mut matched = one.matched.iter().map(|(rule, _)| *rule);
        if matched.any(|rule| self.reads.shell_links || !shell(rule))
            || one.fact.has(Fact::PIPED)
            || self.store.saves_files(one.at)
            || self.store.runs_files(one.at)
        {
            // A step whose text cannot be told is one of an unknown link.
            if let Ok(text) = step_text(one.o, &mut self.budget.detached()) {
                self.store.steps.push((one.at, text));
            }
        }
        if one.matched.is_empty() {
            return Ok(());
        }
        let Begun {
            o,
            at,
            fact,
            unscoped,
            matched,
            kept,
            ..
        } = one;
        let (o, at) = (*o, *at);
        let order = fact.order(at);
        // Of the shell rule a session shows its first match, and those that are
        // steps of its links.
        let first_shell = match unscoped {
            Some(session) => &mut session.first_shell,
            None => &mut self.store.sessions[fact.session as usize].first_shell,
        };
        let first = first_shell.is_none_or(|first| order < first);
        if first && matched.iter().any(|(rule, _)| shell(*rule)) {
            *first_shell = Some(order);
        }
        let runs = fact.has(Fact::PIPED) || self.store.runs_files(at);
        let shows_shell = first || runs || self.reads.shell_links;
        let shown = matched
            .iter()
            .filter(|(rule, _)| shows_shell || !shell(*rule))
            .fold(0, |paths, (_, more)| paths | more);
        let mut free = self.budget.detached();
        let mut without_text = 0;
        for selector in Unheld::at(0, shown).selectors() {
            let field = Unheld::field(selector);
            let Some(shown) = evidence_material(selector, o, &mut free)? else {
                without_text |= 1 << field;
                continue;
            };
            self.store.hashes.push((at, field, digest_of(&shown.hash)?));
            kept.fields.push(KeptField {
                field,
                text: shown.text.into(),
                is_withheld: shown.is_withheld,
            });
        }
        for (rule, paths) in matched {
            self.store.matches.push(RuleMatch {
                at,
                rule: u16::try_from(*rule).map_err(|_| ProcessingError::Bounds)?,
                paths: *paths & !without_text,
            });
        }
        Ok(())
    }

    /// Reads the process-chain matches of an observation. Gives whether the source
    /// had work and room left for them. Neither takes any from the rules, which
    /// read the observation before: matches have room of their own, and none is
    /// read once that is full, or once the source ran out of work and they had half
    /// of its allowance.
    fn read_chains(
        &mut self,
        at: u32,
        o: &CanonicalObservationV2,
        kept: &mut Kept,
    ) -> Result<bool, ProcessingError> {
        let (Some(reader), Some((rules, config))) = (&mut self.chains, self.process) else {
            return Ok(true);
        };
        let ends = self.chains_full || self.budget.chains_took_enough(self.chain_work);
        if ends && MatchReader::reads(o) {
            return Ok(false);
        }
        let before = self.budget.scoring_work();
        let found = self
            .budget
            .whole(|budget| reader.read(o, at as usize, budget))
            .map_err(processing_error)?;
        self.chain_work += self.budget.scoring_work() - before;
        let room = self.limits.chains.saturating_sub(self.store.chains.len());
        self.chains_full |= found.as_ref().is_some_and(|found| found.len() > room);
        let Some(found) = found.filter(|_| !self.chains_full) else {
            return Ok(false);
        };
        let mut unbuilt = BTreeSet::new();
        for (working, shown) in found {
            let (_, place) = working.places();
            match shown {
                Some(shown) => kept.chains.push((place, *shown)),
                None => _ = unbuilt.insert(place),
            }
            self.store.chains.push(working);
        }
        if !unbuilt.is_empty() {
            let mut free = self.budget.detached();
            let context = &config.context;
            let built = shown_matches(rules, o, context, at as usize, &unbuilt, &mut free)?;
            kept.chains.extend(built);
        }
        Ok(true)
    }

    /// Lets go of what is held of matches that will not be shown. What is shown
    /// is decided for the observations read so far, by the code that decides it at
    /// the end. Later ones only push a match from its place among the first or the
    /// last of its rule, so one that is not shown now is not shown then, unless a
    /// later observation makes it a step of a chain or belongs before it. What the
    /// last observations matched is held for the first case; the second is rare,
    /// and a match missed by either is counted as left out.
    fn let_go(&mut self) -> Result<(), ProcessingError> {
        let mut budget = self.budget.detached().limiting(true);
        budget.limit_chains();
        let timeline = Timeline::of(&self.store);
        let mut decided = Vec::with_capacity(timeline.sessions.len());
        let mut input = SessionInput::of(&self.store, &timeline, self.store.chains.iter().cloned());
        let mut stay = Stay::default();
        {
            let views = self.views(&timeline);
            for (view, input) in views.iter().zip(&mut input) {
                let tallies = self.store.sessions[view.number].tallies.clone();
                let input = std::mem::take(input);
                let mut session = self.decide(view, tallies, input, false, &mut budget)?;
                session.rules.find_links(self.rules, view, &mut budget)?;
                decided.push(session);
            }
            let groups = decided.iter().flat_map(|session| session.rules.groups());
            let level = crate::v2::retention::fit(&groups.collect::<Vec<_>>(), self.limits.matches);
            let acts = decided
                .iter()
                .map(|s| s.acts.as_slice())
                .collect::<Vec<_>>();
            let kept_acts = selection::may_keep(&acts, self.limits.actions);
            let chains = || decided.iter().filter_map(|s| s.processes.as_ref());
            let levels = [
                budget.chain_level(chains().flat_map(|chains| chains.levels())),
                budget.chain_level(chains().flat_map(|chains| chains.detailed_levels())),
            ];
            for ((view, session), kept) in views.iter().zip(&decided).zip(kept_acts) {
                let at = |index: usize| view.ordered[index];
                let shown = session.rules.shown_occurrences(level);
                stay.fields.extend(shown.into_iter().map(at));
                for (act, _) in session.acts.iter().zip(kept).filter(|(_, kept)| *kept) {
                    stay.actions.insert(at(act.index()));
                    if act.executes_download() {
                        stay.commands.insert(at(act.index()));
                    }
                }
                if let Some(processes) = session
                    .processes
                    .as_ref()
                    .filter(|_| self.budget.chains_limited())
                {
                    let wanted = processes.wanted(levels).into_iter();
                    stay.chains
                        .extend(wanted.map(|(index, places)| (at(index), places)));
                }
            }
        }
        stay.all_chains = !self.budget.chains_limited();
        self.store.retain(stay, &self.limits, self.detailed);
        Ok(())
    }

    fn views<'s>(&'s self, timeline: &'s Timeline) -> Vec<View<'s, 'a>> {
        timeline
            .sessions
            .iter()
            .map(|(number, range)| View {
                number: *number as usize,
                store: &self.store,
                ordered: &timeline.order[range.clone()],
                session_id: self.store.sessions[*number as usize].id.as_ref(),
                cache: Default::default(),
                missing: Default::default(),
            })
            .collect()
    }

    /// Decides one session from what stayed of its observations. It is `reported`
    /// once the last was read.
    fn decide(
        &self,
        view: &View<'_, 'a>,
        tallies: RuleTallies,
        input: SessionInput,
        reported: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Decided<'a>, ProcessingError> {
        let matched = (input.matched, input.unevaluated);
        let rules = tallies.decide(self.rules, matched, view, reported, budget)?;
        let mut acts = Vec::new();
        let mut followed = view.ordered.len();
        if let Some(evaluator) = &self.evaluator {
            let mut reached = 0;
            // Their text was paid for. The steps from call to call are the session's cost.
            let mut share = budget.least_share().saturating_mul(view.ordered.len());
            let all = budget.own(&mut share, |budget| {
                let shapes = &input.shapes;
                self.follow(evaluator, view, shapes, &mut reached, &mut acts, budget)
            })?;
            if all.is_none() {
                followed = reached;
            }
        }
        let processes = self
            .process
            .map(|(rules, config)| {
                let imported = |matched: &WorkingMatch| {
                    let (index, _) = matched.places();
                    view.fact(index).has(Fact::IMPORT)
                };
                let imports = self.detailed.is_some() && self.store.sessions[view.number].imports;
                let shown = |matched: &WorkingMatch| {
                    let (index, place) = matched.places();
                    let kept = self.store.kept.get(&view.ordered[index])?;
                    let shown = kept.chains.iter().find(|(own, _)| *own == place);
                    shown.map(|(_, shown)| Box::new(shown.clone().moved_to(index)))
                };
                let mut matches = input.chains;
                if !budget.chains_limited() {
                    for (matched, own) in &mut matches {
                        *own = shown(matched);
                    }
                }
                if let Some(finished) = self.finished_calls(view) {
                    for (matched, _) in &mut matches {
                        matched.finish(finished[matched.places().0]);
                    }
                }
                let mut chains = ProcessChainSessionEvaluation::unread(Vec::new());
                budget.whole(|budget| {
                    chains.decide(
                        rules,
                        matches,
                        imports.then_some(&imported),
                        view.session_id.map(CorrelationId::value),
                        &session_config(config, self.detailed),
                        budget,
                    )
                })?;
                Ok(chains)
            })
            .transpose()
            .map_err(processing_error)?;
        Ok(Decided {
            rules,
            acts,
            followed,
            processes,
        })
    }

    /// Where the call of each observation finished without an error, where that
    /// counts.
    fn finished_calls(&self, view: &View<'_, 'a>) -> Option<Vec<Option<usize>>> {
        let options = self.detailed.filter(|options| options.chains_need_results);
        options.map(|_| {
            let facts = (0..view.ordered.len()).map(|index| view.fact(index));
            crate::v2::modifier_link::finished(facts.map(Fact::told))
        })
    }

    /// Follows the chains of a session's actions, `reached` observations of them.
    fn follow(
        &self,
        evaluator: &ActionEvaluator<'a>,
        view: &View<'_, 'a>,
        shapes: &HashMap<u32, u32>,
        reached: &mut usize,
        acts: &mut Vec<Act<'a>>,
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        let mut links = SessionLinks::new(
            evaluator.export,
            &evaluator.rules.bundled,
            evaluator.options,
        );
        let mut calls = crate::v2::modifier_link::Calls::default();
        let finished = self.finished_calls(view);
        let nothing = Rc::new(Shape::default());
        for (index, at) in view.ordered.iter().enumerate() {
            *reached = index;
            let fact = view.fact(index);
            let call = if links.reads_calls() {
                calls.place(fact.call())
            } else {
                0
            };
            let shape = shapes
                .get(at)
                .map(|shape| &self.store.shapes[*shape as usize]);
            // An observation without commands that no rule matched links nothing.
            if shape.is_none() && !fact.has(Fact::COMMANDS) {
                continue;
            }
            let place = Place {
                index,
                call,
                time: fact.time(),
                scoped: view.session_id.is_some(),
                used_from: finished.as_ref().map_or(Some(index), |calls| calls[index]),
            };
            let commands = FactCommands {
                at: *at,
                fact,
                files: &self.store.files,
            };
            let matched = shape.unwrap_or(&nothing);
            let linked = links.follow(
                place,
                (&matched.ids, &matched.categories),
                matched.rules.iter().copied(),
                &commands,
                budget,
            )?;
            if shape.is_none() && linked.completed.is_empty() {
                continue;
            }
            acts.push(Act {
                index: u32::try_from(index).map_err(|_| ProcessingError::Bounds)?,
                shape: Rc::clone(matched),
                linked: (!linked.completed.is_empty() || linked.remainder.is_some())
                    .then(|| Box::new(linked)),
            });
        }
        Ok(())
    }

    /// Decides one session and what is reported of it but its action records.
    fn finish_session(
        &self,
        view: &View<'_, 'a>,
        tallies: RuleTallies,
        summary: SessionSummary<Order>,
        input: SessionInput,
        budget: &mut RetentionBudget,
    ) -> Result<Finished<'a>, ProcessingError> {
        let mut decided = self.decide(view, tallies, input, true, budget)?;
        decided.rules.identify_matches(
            |index| (view.fact(index).observation_id(), view.fact(index).time()),
            |index, selector| view.hash(index, selector),
        );
        if decided.followed < view.ordered.len() {
            budget.limit_output();
        }
        let read = |index: usize| index < decided.followed && !view.fact(index).has(Fact::UNREAD);
        let unread = (0..view.ordered.len()).filter(|index| !read(*index));
        let unread = unread.count();
        let mut unread_records = 0;
        if unread > 0 {
            let matched = decided.rules.occurrences(None).into_iter();
            unread_records = matched.filter(|index| !read(*index)).count();
        }
        if decided
            .rules
            .detectors()
            .iter()
            .any(|d| d.detector_error_count() != 0)
        {
            return Err(ProcessingError::Evaluation);
        }
        let (mut findings, mut shortened) = (Vec::new(), 0);
        if let (Some(options), Some(processes)) = (self.detailed, &decided.processes)
            && !budget.chains_limited()
        {
            let results = processes.detailed_results();
            match view.report_processes(results, options, budget) {
                Ok(found) => (findings, shortened) = found,
                Err(_) if budget.chains_limited() => {}
                Err(error) => return Err(error),
            }
        }
        // Also what was read and then not linked.
        let chains = decided.processes.iter().flat_map(|c| c.unevaluated());
        let unevaluated = decided.rules.unevaluated().iter().chain(chains);
        let unevaluated = unevaluated.map(|index| view.ordered[*index]);
        let unevaluated = unevaluated.collect::<Vec<_>>();
        let (session, limits) = summary.finish(
            self.session_read(!unevaluated.is_empty()),
            decided.rules,
            decided.processes,
            findings,
            budget,
        )?;
        Ok(Finished {
            session,
            limits,
            acts: decided.acts,
            unevaluated,
            shortened,
            unread,
            unread_records,
        })
    }

    /// Decides the source once its last observation was read.
    pub fn finish(mut self) -> Result<StreamedEvaluation, ProcessingError> {
        if !self.batch.is_empty() {
            self.read_batch();
        }
        if let Some(error) = self.failed {
            return Err(error);
        }
        let timeline = Timeline::of(&self.store);
        self.store.compare_identities()?;
        let mut tallies = self
            .store
            .sessions
            .iter_mut()
            .map(|session| Some(std::mem::take(&mut session.tallies)))
            .collect::<Vec<_>>();
        let mut summaries = self
            .store
            .sessions
            .iter_mut()
            .map(|session| Some(std::mem::take(&mut session.summary)))
            .collect::<Vec<_>>();
        let mut budget = std::mem::replace(&mut self.budget, RetentionBudget::new());
        let mut outcome = SourceOutcome::default();
        for limit in std::mem::take(&mut self.unscoped_limits) {
            outcome.limit(limit);
        }
        let chains = std::mem::take(&mut self.store.chains).into_iter();
        let inputs = SessionInput::of(&self.store, &timeline, chains);
        let views = self.views(&timeline);
        let mut actions = Vec::new();
        let mut interruption = self.stopped;
        let facts = self.store.facts.iter();
        let unscoped = facts.filter(|fact| fact.session == Fact::NO_SESSION);
        let mut unread = unscoped.filter(|fact| fact.has(Fact::UNREAD)).count();
        let mut unread_records = 0;
        let mut unevaluated = self.store.unevaluated.clone();
        for (view, input) in views.iter().zip(inputs) {
            interruption = interruption.or_else(|| budget.check_stop());
            if interruption.is_some() {
                break;
            }
            let read = (tallies[view.number].take(), summaries[view.number].take());
            let (Some(tallies), Some(summary)) = read else {
                return Err(ProcessingError::Evaluation);
            };
            let finished = self.finish_session(view, tallies, summary, input, &mut budget);
            // Work that was stopped inside the session may have failed or have been
            // given up. Either way the session is unfinished, and nothing of it is
            // reported.
            interruption = budget.stopped();
            if interruption.is_some() {
                break;
            }
            let finished = finished?;
            unread += finished.unread;
            unread_records += finished.unread_records;
            unevaluated.extend(finished.unevaluated);
            outcome.omissions.shortened_action_records += finished.shortened;
            outcome.add(finished.session, finished.limits);
            actions.push(finished.acts);
        }
        // Finishing the decided sessions always completes, stopped or not.
        budget.control(None);
        let matches = outcome.matches();
        if matches > self.limits.matches
            || actions.iter().map(Vec::len).sum::<usize>() > self.limits.actions
        {
            budget.limit_output();
        }
        if budget.is_limited() {
            outcome.find_links(self.rules, &views, &mut budget)?;
        }
        let mut unread_chains = 0;
        if let Some(process) = self.process.filter(|_| budget.chains_limited()) {
            unread_chains = outcome.select_chains(process, self.detailed, &views, &mut budget)?;
        }
        let limited = budget.is_limited();
        outcome.retain_matches(&views, &mut budget)?;
        if budget.is_limited() && !limited {
            // Showing all of it passed the bounds.
            outcome.find_links(self.rules, &views, &mut budget)?;
            outcome.retain_matches(&views, &mut budget)?;
        }
        if let Some(evaluator) = &self.evaluator {
            let unproven = interruption.is_some() || unread > 0;
            let nothing_built = actions.iter().map(|_| Vec::new()).collect();
            let mut retained = evaluator.retain(
                &actions,
                nothing_built,
                &mut budget,
                |session, act: &Act<'a>, left, budget| {
                    let view = &views[session];
                    let Some(mut text) = view.action_text(act) else {
                        return Ok(None);
                    };
                    let identity = view.replay_identity(act.index()).filter(|_| !unproven);
                    let mut view = view;
                    let whole = budget.keeps_detail();
                    let mut record = |detail, budget: &mut RetentionBudget| {
                        let identity = identity.clone();
                        evaluator.record(act, &mut view, &mut text, identity, detail, budget)
                    };
                    let shown =
                        budget.reporting(1, left, |budget| record(RecordDetail::Whole, budget))?;
                    if let Some(shown) = shown {
                        return Ok(Some((shown, whole)));
                    }
                    let mut share = budget.least_share();
                    let bare =
                        budget.own(&mut share, |budget| record(RecordDetail::Bare, budget))?;
                    Ok(bare.map(|record| (record, false)))
                },
            )?;
            retained.omitted += unread_records + unread_chains;
            // The records of a session that a stop interrupted are not reported.
            let finished = views.iter().take(actions.len());
            retained.shortened += finished.map(View::records_missing_context).sum::<usize>();
            outcome.keep_actions(retained, (unread > 0).then_some(unread));
        }
        if let Some(stop) = interruption {
            outcome.limit(stop.visibility_limit());
        }
        if self.store.passed_over > 0 {
            outcome.limit(VisibilityLimit::DetectorNotEvaluated);
        }
        let evaluation = outcome.evaluation(
            &SourceIdentity {
                client: self.client,
                source_id: &self.source_id,
                instance: Some(&self.instance),
            },
            &self.work,
            &budget,
            interruption,
            Vec::new(),
        );
        let finished = views
            .iter()
            .take(actions.len())
            .map(|view| view.number as u32);
        let finished = interruption.map(|_| finished.collect::<HashSet<_>>());
        let places = self.limits.places;
        unevaluated.sort_unstable();
        unevaluated.dedup();
        let (unevaluated_observations, unevaluated, unlisted_records) =
            self.store
                .places_of(&unevaluated, places, finished.as_ref());
        Ok(StreamedEvaluation {
            evaluation,
            unevaluated_observations,
            unevaluated,
            unlisted_records,
        })
    }
}

/// What one session's rules, actions and process chains come to.
struct Decided<'a> {
    rules: RuleV1SessionEvaluation,
    acts: Vec<Act<'a>>,
    /// How many observations they were followed through before the source ran
    /// out of work.
    followed: usize,
    processes: Option<ProcessChainSessionEvaluation>,
}

/// A session as it is reported.
struct Finished<'a> {
    session: CanonicalSessionEvaluation,
    limits: Vec<VisibilityLimit>,
    acts: Vec<Act<'a>>,
    /// The observations of it that some rule did not evaluate.
    unevaluated: Vec<u32>,
    /// How many of its process-chain records were shortened.
    shortened: usize,
    /// How many of its observations were not read as actions, and how many of
    /// those a rule matched.
    unread: usize,
    unread_records: usize,
}

/// An action some rule matched, or that runs a download.
struct Act<'a> {
    index: u32,
    shape: Rc<Shape<'a>>,
    linked: Option<Box<Linked<'a>>>,
}

impl<'a> Action<'a> for Act<'a> {
    fn index(&self) -> usize {
        self.index as usize
    }
    fn rules(&self) -> impl Iterator<Item = &'a RuleV1CompatibilityRule> {
        self.shape.rules.iter().copied()
    }
    fn completed(&self) -> &[Completed<'a>] {
        self.linked.as_ref().map_or(&[], |linked| &linked.completed)
    }
    fn executes_download(&self) -> bool {
        self.linked
            .as_ref()
            .is_some_and(|linked| linked.execution.is_some())
    }
    fn repeated(&self) -> u64 {
        self.linked.as_ref().map_or(0, |linked| linked.repeated)
    }
    fn remainder(&self) -> Option<&ActionRemainder> {
        self.linked.as_ref()?.remainder.as_ref()
    }
}

/// Everything decided about one session needs beside its facts.
#[derive(Default)]
struct SessionInput {
    /// The matches of each rule, in session order.
    matched: Vec<Vec<Unheld>>,
    unevaluated: Vec<usize>,
    /// The process-chain matches, in session order.
    chains: Vec<ChainMatch>,
    /// What each action matched, by its observation.
    shapes: HashMap<u32, u32>,
}

impl SessionInput {
    fn of(
        store: &Store<'_>,
        timeline: &Timeline,
        chains: impl Iterator<Item = WorkingMatch>,
    ) -> Vec<Self> {
        let rules = store.rules;
        let mut inputs = timeline
            .sessions
            .iter()
            .map(|_| Self {
                matched: vec![Vec::new(); rules],
                ..Self::default()
            })
            .collect::<Vec<_>>();
        let place = |at: u32| {
            let input = timeline.input_of[store.facts.get(at as usize).session as usize];
            (input as usize, timeline.positions[at as usize] as usize)
        };
        for matched in store.matches.iter() {
            let (input, index) = place(matched.at);
            inputs[input].matched[usize::from(matched.rule)].push(Unheld::at(index, matched.paths));
        }
        for at in &store.unevaluated {
            let (input, index) = place(*at);
            inputs[input].unevaluated.push(index);
        }
        for matched in chains {
            let (at, _) = matched.places();
            let (input, index) = place(at as u32);
            inputs[input].chains.push((matched.moved_to(index), None));
        }
        for (at, shape) in store.acts.iter() {
            let (input, _) = place(*at);
            inputs[input].shapes.insert(*at, *shape);
        }
        for input in &mut inputs {
            for matched in &mut input.matched {
                matched.sort_unstable_by_key(|matched| matched.occurrence());
            }
            input.unevaluated.sort_unstable();
            input.chains.sort_by_key(|(matched, _)| matched.places());
        }
        inputs
    }
}

#[cfg(test)]
mod tests;
