//! Canonical processing. One invocation is one caller-verified source
//! instance, never a collection of files grouped by their session strings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::clients::{ClientId, NativeSource};
use telltale_schema::observation::{
    CanonicalObservationV2, CapabilityAvailability, CapabilityId, CorrelationId, CorrelationOrigin,
    MAX_CANONICAL_RETAINED_BYTES, ObservationBody, SourceScale,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::DetectionError;
use super::RuleV1CompatibilityPlan;
use super::control::{ControlProbe, ScanControl, ScanStop};
use super::process_chain::{
    ProcessChainSessionEvaluation, ReportedChains, ShownMatch, evaluate_tool_process_chain_views,
    session_config, shown_matches,
};
use super::retention::Level;
use super::rule_v1::{
    HeldObservations, ReadSession, RuleV1DetectorSessionEvaluation, RuleV1SessionEvaluation,
    evaluate_rule_v1_session_with_tokens,
};
use crate::process_chain::ProcessChainConfig;

// Per-source floors. Each scales with the bytes read from a JSONL session
// source; see `SourceScale`.
pub const MAX_SOURCE_OBSERVATIONS: usize = 65_536;
pub const MAX_PROJECTION_ITEMS: usize = 4096;
pub const MAX_COMPATIBILITY_STRING_BYTES: usize =
    telltale_schema::observation::LOCAL_MAX_STRING_BYTES;
pub const MAX_COMPATIBILITY_RETAINED_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVALUATION_BYTE_VISITS: usize = 256 * 1024 * 1024;
/// What a charge is for. While a source has work left every charge draws on
/// the same allowance. After that, only under
/// [`EvaluationWorkBudget::limiting_output`], each account has its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Account {
    /// Which rules, modifiers and chains match: as much again as the source's
    /// whole allowance, of which observations that are too costly get no more
    /// than leaves the others half.
    Scoring,
    /// What a match shows beside its score: nothing more.
    Detail,
    /// Reading one observation for its actions and building its bare record: as much as
    /// its own size allows ([`RetentionBudget::own_share`]), whatever others cost.
    Own,
    /// Everything else, which builds the output from what is known. What the
    /// source may retain bounds it. The parts that read source text again share
    /// a quarter; see [`RetentionBudget::reporting`].
    Report,
}

/// What an observation may cost on its own account, for each of its bytes and
/// [`OWN_FLOOR_BYTES`] more: this much, and so much for each pattern of the rules, by
/// [`pattern_weight`]. The rules are the operator's, so no session can raise it, and all
/// shares together are linear in the source.
const OWN_WORK: usize = 128;
const OWN_PATTERN_WORK: usize = 3;
const OWN_FLOOR_BYTES: usize = 64;

/// How much of a call a pattern can read, against one that reads its text once. One on
/// commands also reads them without comments, without quotes, and those inside them; an
/// exclusion reads the same again.
fn pattern_weight(pattern: &telltale_rules::RuleV1CompatibilityMatcher) -> usize {
    let texts = if pattern.target == "command" { 3 } else { 1 };
    texts * (1 + usize::from(pattern.exclusion_regex.is_some()))
}

/// [`RetentionBudget::action_patterns`] of these rules.
pub(crate) fn pattern_weights(rules: &telltale_rules::RuleV1CompatibilityExport) -> usize {
    let patterns = rules.rules().iter().flat_map(|rule| &rule.matchers);
    patterns.map(pattern_weight).sum()
}

/// One source's bounds: each per-source floor scaled by `SourceScale`.
/// `MAX_COMPATIBILITY_STRING_BYTES` bounds one value and does not scale.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SourceBounds {
    pub(crate) work: usize,
    /// What scoring one observation may cost before the rest counts as costly.
    /// The costliest text an observation holds needs about this much, whatever
    /// the source's size.
    pub(crate) observation_work: usize,
    /// See [`OWN_WORK`].
    pub(crate) own_work: usize,
    pub(crate) own_pattern_work: usize,
    pub(crate) own_floor: usize,
    pub(crate) observations: usize,
    pub(crate) canonical_retained: usize,
    pub(crate) projection_items: usize,
    pub(crate) compatibility_bytes: usize,
    /// Matches that keep their evidence once a source passes the bounds above.
    pub(crate) kept_matches: usize,
    /// Process-chain results that are shown then, and matches held to decide them.
    pub(crate) kept_chains: usize,
    pub(crate) chain_matches: usize,
    /// Actions that keep their record then, and the text of their excerpts and
    /// context.
    pub(crate) kept_actions: usize,
    pub(crate) action_detail: usize,
}

impl SourceBounds {
    pub(crate) fn new(scale: SourceScale) -> Self {
        let compatibility_bytes = scale.apply(MAX_COMPATIBILITY_RETAINED_BYTES);
        Self {
            work: scale.apply_to_work(MAX_EVALUATION_BYTE_VISITS),
            observation_work: MAX_EVALUATION_BYTE_VISITS / 32,
            own_work: OWN_WORK,
            own_pattern_work: OWN_PATTERN_WORK,
            own_floor: OWN_FLOOR_BYTES,
            observations: scale.apply(MAX_SOURCE_OBSERVATIONS),
            canonical_retained: scale.apply(MAX_CANONICAL_RETAINED_BYTES),
            projection_items: scale.apply(MAX_PROJECTION_ITEMS),
            compatibility_bytes,
            kept_matches: scale
                .apply(super::retention::MAX_KEPT_MATCHES)
                .min(super::retention::MAX_KEPT_SOURCE_MATCHES),
            kept_chains: scale
                .apply(super::retention::MAX_KEPT_CHAINS)
                .min(super::retention::MAX_KEPT_SOURCE_CHAINS),
            chain_matches: scale.apply(super::retention::MAX_CHAIN_MATCHES),
            kept_actions: super::retention::MAX_KEPT_ACTIONS,
            action_detail: super::retention::MAX_ACTION_DETAIL_BYTES.max(compatibility_bytes),
        }
    }
}

/// The largest source that may use its whole allowance on a reading that is
/// dropped where that does not suffice.
const WHOLE_ALLOWANCE_BYTES: usize = 32 * 1024 * 1024;

/// A source-scoped work counter shared by authoritative evaluation, optional
/// policy comparison, and projection. Reusing it never refunds charged work.
/// Independently bounded supplementary readings do not charge this counter.
/// The default holds every bound at its floor.
#[derive(Default)]
pub struct EvaluationWorkBudget {
    used: Arc<AtomicUsize>,
    scale: SourceScale,
    probe: ControlProbe,
    limits_output: bool,
    #[cfg(test)]
    pub(crate) set_bounds: Option<SourceBounds>,
    /// Whether a pass that needs more than the shared allowance fails even
    /// when it limits its output.
    fails_out_of_work: bool,
    /// Whether passing the shared allowance fails, while passing any other
    /// bound still shows less.
    fails_past_allowance: bool,
    /// Whether half of the shared allowance is kept back.
    halved: bool,
    no_action_work: bool,
}

impl EvaluationWorkBudget {
    /// A budget whose bounds scale with the bytes read from the source.
    pub fn for_source(scale: SourceScale) -> Self {
        Self {
            scale,
            ..Self::default()
        }
    }

    /// Show less of a source that retains more than its bounds, instead of
    /// failing it with [`ProcessingError::Bounds`]. Every observation is still
    /// evaluated, and rules, scores and chains do not change; the evaluation
    /// counts what it left out ([`CanonicalSourceEvaluation::omissions`]).
    ///
    /// A source that needs more than its work allowance also shows less, and
    /// may use as much again to score every observation, up to a quarter for the
    /// excerpts and context it reports, and for each observation held an amount by
    /// its size and the patterns of the rules, to read its actions. Projecting that is bounded by what the source
    /// retained. One that needs still more is scored as far as that goes, and one
    /// observation cannot take what the others need:
    /// [`CanonicalSourceEvaluation::unevaluated`] names the observations left.
    pub fn limiting_output(mut self) -> Self {
        self.limits_output = true;
        self
    }

    /// Fail a source that needs more than its work allowance, for a caller that
    /// then reads less of it. Its other bounds keep their handling. A source
    /// over [`WHOLE_ALLOWANCE_BYTES`] has half the allowance here, as reading a
    /// large one twice takes long. The other half is left to what follows the
    /// evaluation ([`Self::without_control`]).
    #[doc(hidden)]
    pub fn failing_past_allowance(mut self) -> Self {
        self.halved = self.scale.is_over(WHOLE_ALLOWANCE_BYTES);
        self.fails_past_allowance = true;
        self
    }

    /// Leave a source that ran out of work none for reading its actions, for a test of
    /// what a host is then told. No known call costs more than it is given. A release
    /// build does not have it.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn without_action_work(mut self) -> Self {
        self.no_action_work = true;
        self
    }

    /// Whether [`Self::failing_past_allowance`] was set.
    #[doc(hidden)]
    pub fn fails_past_allowance(&self) -> bool {
        self.fails_past_allowance
    }

    /// Whether [`Self::failing_past_allowance`] was set and it is passed.
    #[doc(hidden)]
    pub fn has_failed_past_allowance(&self) -> bool {
        self.fails_past_allowance && self.is_exhausted()
    }

    /// Let evaluation under this budget stop cooperatively when `control`
    /// says so. An interrupted evaluation keeps only the sessions it finished
    /// and reports the stop (see [`CanonicalSourceEvaluation::interruption`]).
    /// Charges made through [`Self::charge`] are not interrupted.
    pub fn with_control(mut self, control: ScanControl) -> Self {
        self.fails_out_of_work = control.fails_out_of_work();
        self.probe = ControlProbe::new(control);
        self
    }

    #[cfg(test)]
    pub(crate) fn tripping_at(at: u32) -> Self {
        Self {
            probe: ControlProbe::tripping_at(at),
            ..Self::default()
        }
    }

    /// The same shared allowance without scan control, for a diagnostic pass
    /// whose stop must not mark the authoritative evaluation as interrupted. It
    /// uses only what is left of the whole allowance and fails past it, as a
    /// partial comparison proves nothing.
    pub fn without_control(&self) -> Self {
        Self {
            used: Arc::clone(&self.used),
            scale: self.scale,
            probe: ControlProbe::default(),
            limits_output: self.limits_output,
            #[cfg(test)]
            set_bounds: self.set_bounds,
            fails_out_of_work: true,
            fails_past_allowance: true,
            halved: false,
            no_action_work: self.no_action_work,
        }
    }

    fn bounds(&self) -> SourceBounds {
        let mut bounds = SourceBounds::new(self.scale);
        #[cfg(test)]
        if let Some(set) = self.set_bounds {
            bounds = set;
        }
        if self.halved {
            bounds.work -= bounds.work / 2;
        }
        if self.no_action_work {
            (bounds.own_work, bounds.own_pattern_work) = (0, 0);
        }
        bounds
    }

    /// Whether a source that needs more than its work allowance is reported as
    /// far as it was scored ([`Self::limiting_output`]).
    pub fn shows_what_it_scored(&self) -> bool {
        self.limits_output && !self.fails_out_of_work
    }

    /// The stop this budget's evaluation observed, if any.
    pub fn interruption(&self) -> Option<ScanStop> {
        self.probe.stopped()
    }

    /// Charge `bytes` of the caller's own work over this source (such as
    /// tokenizing its observations) to the shared allowance. Exhaustion is
    /// [`ProcessingError::Bounds`], and later charges fail too.
    pub fn charge(&self, bytes: usize) -> Result<(), ProcessingError> {
        RetentionBudget::within_bounds(self.used.clone(), self.bounds()).charge(bytes)
    }

    /// The same allowance, scan control included.
    pub(super) fn share(&self) -> Self {
        Self {
            probe: self.probe.clone(),
            fails_out_of_work: self.fails_out_of_work,
            fails_past_allowance: self.fails_past_allowance,
            halved: self.halved,
            ..self.without_control()
        }
    }

    /// What evaluating the source of this name and instance may retain.
    pub(super) fn retention(
        &self,
        tokenized: bool,
        source_id: &str,
        instance: Option<&CorrelationId>,
    ) -> Result<RetentionBudget, ProcessingError> {
        let mut budget = RetentionBudget::within_bounds(self.used.clone(), self.bounds())
            .limiting(self.limits_output);
        budget.accounts = self.shows_what_it_scored();
        budget.fails_past_allowance = self.fails_past_allowance;
        budget.tokenized = tokenized;
        budget.retain_text(source_id)?;
        if let Some(instance) = instance {
            budget.retain_text(instance.value())?;
        }
        Ok(budget)
    }

    #[cfg(test)]
    pub(crate) fn with_used_bytes(bytes: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(bytes)),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Whether the source needed more than its work allowance. Evaluation then
    /// failed, or showed less under [`Self::limiting_output`]. Distinguishes
    /// it from retention failures, which also use [`ProcessingError::Bounds`].
    pub fn is_exhausted(&self) -> bool {
        self.used.load(Ordering::Relaxed) > self.bounds().work
    }

    /// Whether the source needed more than half of its work allowance, for a
    /// caller that reads the rest of it for less.
    #[doc(hidden)]
    pub fn is_half_used(&self) -> bool {
        self.used.load(Ordering::Relaxed) > self.bounds().work / 2
    }
}

/// Source-wide accounting for compatibility material and the bounded work used
/// to retain it. Callers consume capacity before allocating retained values.
pub(crate) struct RetentionBudget {
    items: usize,
    bytes: usize,
    pub(crate) work_bytes: Arc<AtomicUsize>,
    pub(crate) bounds: SourceBounds,
    /// Whether the evaluated observations are tokenized: output text is then
    /// sanitized, rendered and sanitized again (`super::tokenization::sanitized`).
    pub(crate) tokenized: bool,
    /// Cooperative scan control; a stop fails the next charge.
    probe: ControlProbe,
    charges: u32,
    /// Whether passing the item or byte bound limits what is retained instead
    /// of failing ([`EvaluationWorkBudget::limiting_output`]).
    limiting: bool,
    limited: bool,
    /// Whether accounts have work of their own once the source used its
    /// allowance, instead of failing.
    pub(crate) accounts: bool,
    /// Whether they have none all the same ([`EvaluationWorkBudget::failing_past_allowance`]).
    pub(crate) fails_past_allowance: bool,
    /// Items and bytes of results that are never left out, which keep the item
    /// and byte bounds to themselves.
    whole: (usize, usize),
    counts_whole: bool,
    /// Whether process chains passed those bounds, so that what is shown of them
    /// is selected instead.
    chains_limited: bool,
    chain_matches: usize,
    /// Bytes of action excerpts and context.
    detail: usize,
    account: Account,
    /// Work charged to scoring and to reporting since the source ran out.
    scoring: usize,
    report: usize,
    scoring_spent: bool,
    /// What is left of the share of the part being worked on.
    share: usize,
    /// What observations cost past [`SourceBounds::observation_work`], together.
    costly: usize,
    /// Whether a charge was refused for want of work.
    ran_out: bool,
    /// Whether something was refused for want of room.
    full: bool,
    /// How many patterns the rules have that read actions, by [`pattern_weight`].
    pub(crate) action_patterns: usize,
}

/// Items and bytes a budget counted at one point.
#[derive(Clone, Copy)]
pub(crate) struct Retained {
    items: usize,
    bytes: usize,
    whole: (usize, usize),
}

impl RetentionBudget {
    pub(crate) fn new() -> Self {
        Self::within_bounds(Arc::default(), SourceBounds::new(SourceScale::FLOOR))
    }

    #[cfg(test)]
    pub(crate) fn with_work(work_bytes: Arc<AtomicUsize>, scale: SourceScale) -> Self {
        Self::within_bounds(work_bytes, SourceBounds::new(scale))
    }

    pub(crate) fn within_bounds(work_bytes: Arc<AtomicUsize>, bounds: SourceBounds) -> Self {
        Self {
            items: 0,
            bytes: 0,
            work_bytes,
            bounds,
            tokenized: false,
            probe: ControlProbe::default(),
            charges: 0,
            limiting: false,
            limited: false,
            accounts: false,
            fails_past_allowance: false,
            whole: (0, 0),
            counts_whole: false,
            chains_limited: false,
            chain_matches: 0,
            detail: 0,
            account: Account::Report,
            scoring: 0,
            report: 0,
            scoring_spent: false,
            share: usize::MAX,
            costly: 0,
            ran_out: false,
            full: false,
            action_patterns: 0,
        }
    }

    pub(crate) fn limiting(mut self, limiting: bool) -> Self {
        self.limiting = limiting;
        self.accounts = limiting;
        self
    }

    /// Lets scan control stop what is charged from here on, or no more of it.
    pub(super) fn control(&mut self, work: Option<&EvaluationWorkBudget>) {
        self.probe = work.map(|work| work.probe.clone()).unwrap_or_default();
    }

    /// The stop scan control asks for now, or one it asked for before.
    pub(super) fn check_stop(&self) -> Option<ScanStop> {
        self.probe.check()
    }

    /// The stop that ended some work of the source, if one did.
    pub(super) fn stopped(&self) -> Option<ScanStop> {
        self.probe.stopped()
    }

    pub(crate) fn limits_output(&self) -> bool {
        self.limiting
    }

    /// Limits what is retained from here on, as if a bound had been passed.
    pub(crate) fn limit_output(&mut self) {
        self.limiting = true;
        self.limited = true;
    }

    /// Whether the source has passed a bound that limits what it retains.
    pub(crate) fn is_limited(&self) -> bool {
        self.limited
    }

    /// Whether retaining this much in all passes the scaled bounds; `None` when
    /// that is refused.
    fn past_bounds(&self, items: usize, bytes: usize) -> Option<bool> {
        let past = items > self.bounds.projection_items || bytes > self.bounds.compatibility_bytes;
        let fits = Self::weight(items, bytes) <= self.most_retained();
        (!past || self.limiting && fits).then_some(past)
    }

    fn weight(items: usize, bytes: usize) -> usize {
        items
            .saturating_mul(super::retention::ITEM_BYTES)
            .saturating_add(bytes)
    }

    /// What a source that limits its output may retain in all.
    fn most_retained(&self) -> usize {
        let past = super::retention::MAX_RETAINED_PAST_BOUND_BYTES;
        self.bounds.compatibility_bytes.saturating_add(past)
    }

    /// Runs `work`, or gives `None` where a source that limits its output has no room
    /// for what it retains, and counts none of it.
    pub(crate) fn with_room<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        let before = self.retained();
        self.full = false;
        let result = work(self);
        if result.is_err() && self.full && self.limiting {
            self.recount(before);
            return Ok(None);
        }
        result.map(Some)
    }

    /// Runs `work` that retains process chains, whole as long as together they
    /// keep the bounds everything shares. Passing those fails, and a source that
    /// limits its output is then [`Self::chains_limited`]: its chains are read
    /// on, and selected at the end.
    pub(crate) fn whole<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let outer = std::mem::replace(&mut self.counts_whole, !self.chains_limited);
        let result = work(self);
        self.counts_whole = outer;
        result
    }

    pub(crate) fn chains_limited(&self) -> bool {
        self.chains_limited
    }

    /// Takes the process chains as a selection already.
    pub(crate) fn limit_chains(&mut self) {
        self.chains_limited = true;
    }

    /// Counts matches of process chains, or refuses them past what the source may
    /// hold to decide its sessions.
    pub(crate) fn count_chain_matches(&mut self, matches: usize) -> bool {
        let total = self.chain_matches.saturating_add(matches);
        let holds = total <= self.bounds.chain_matches || !self.limiting;
        if holds {
            self.chain_matches = total;
        }
        holds
    }

    /// What is retained so far, to count a second attempt from the same start.
    pub(crate) fn retained(&self) -> Retained {
        Retained {
            items: self.items,
            bytes: self.bytes,
            whole: self.whole,
        }
    }

    /// The work charged so far to both allowances of scoring.
    pub(crate) fn scoring_work(&self) -> usize {
        let shared = self.work_bytes.load(Ordering::Relaxed);
        shared.min(self.bounds.work).saturating_add(self.scoring)
    }

    /// Whether process chains that took `work` are to leave the rest to the rules:
    /// once the source ran out of work, when it was half of its allowance.
    pub(crate) fn chains_took_enough(&self, work: usize) -> bool {
        self.is_exhausted() && work > self.bounds.work / 2
    }

    /// Goes back to what `retained` counted. The work done since stays spent.
    pub(crate) fn recount(&mut self, retained: Retained) {
        (self.items, self.bytes) = (retained.items, retained.bytes);
        self.whole = retained.whole;
    }

    /// Runs `work` as if it had retained nothing, nor passed a bound with it.
    pub(crate) fn unretained<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let before = (self.retained(), self.limited);
        let result = work(self);
        self.recount(before.0);
        self.limited = before.1;
        result
    }

    /// Whether another action record keeps its excerpts and context.
    pub(crate) fn keeps_detail(&self) -> bool {
        !self.limited || self.detail < self.bounds.action_detail
    }

    pub(crate) fn add_detail(&mut self, bytes: usize) {
        self.detail = self.detail.saturating_add(bytes);
    }

    /// A budget with the same bounds and none of this one's spending. For work a
    /// declared operation adds to a reading: it must not consume what the
    /// source would have had without the declaration.
    pub(crate) fn detached(&self) -> Self {
        Self {
            items: 0,
            bytes: 0,
            work_bytes: Arc::default(),
            bounds: self.bounds,
            tokenized: self.tokenized,
            probe: self.probe.clone(),
            charges: 0,
            limiting: false,
            limited: false,
            accounts: false,
            fails_past_allowance: false,
            whole: (0, 0),
            counts_whole: false,
            chains_limited: false,
            chain_matches: 0,
            detail: 0,
            account: Account::Report,
            scoring: 0,
            report: 0,
            scoring_spent: false,
            share: usize::MAX,
            costly: 0,
            ran_out: false,
            full: false,
            action_patterns: 0,
        }
    }

    /// Fails with [`ProcessingError::Bounds`] once scan control stops, without
    /// spending work: the evaluation loop recognizes the sticky stop and keeps
    /// only finished sessions, whatever error the interrupted work returned.
    #[allow(deprecated, reason = "try_update is unavailable on the embedding MSRV")]
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), ProcessingError> {
        if self.probe.check_charge(&mut self.charges).is_some() {
            return Err(ProcessingError::Bounds);
        }
        let bytes = bytes.max(1);
        // What an observation costs past its share is counted by itself.
        let costly = if self.account == Account::Scoring {
            bytes.saturating_sub(self.share)
        } else {
            0
        };
        let shared = self
            .work_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                total
                    .checked_add(bytes)
                    .filter(|bytes| *bytes <= self.bounds.work)
            })
            .is_ok();
        if !shared {
            self.work_bytes
                .store(self.bounds.work.saturating_add(1), Ordering::Relaxed);
            let scoring = self.scoring.saturating_add(bytes);
            let refused = !self.accounts
                || self.fails_past_allowance
                || match self.account {
                    Account::Scoring => {
                        self.scoring_spent |= scoring > self.bounds.work;
                        scoring > self.bounds.work
                            || costly > 0
                                && self.costly.saturating_add(costly) > self.bounds.work / 2
                    }
                    Account::Detail => true,
                    Account::Own | Account::Report => bytes > self.share,
                };
            if refused {
                self.ran_out = true;
                return Err(ProcessingError::Bounds);
            }
            match self.account {
                Account::Scoring => self.scoring = scoring,
                Account::Own => {}
                _ => self.report = self.report.saturating_add(bytes),
            }
        }
        self.costly = self.costly.saturating_add(costly);
        self.share = self.share.saturating_sub(bytes);
        #[cfg(test)]
        tests::out_of_work::CHARGED
            .with(|charged| charged.set(charged.get().saturating_add(bytes)));
        Ok(())
    }

    /// Runs `work` with its charges on `account`, none of them on a share the
    /// caller works within.
    pub(crate) fn on<T>(&mut self, account: Account, work: impl FnOnce(&mut Self) -> T) -> T {
        let outer = (self.account, self.share);
        (self.account, self.share) = (account, usize::MAX);
        let result = work(self);
        (self.account, self.share) = outer;
        result
    }

    /// Runs `work` with at most `share`, and within the share the caller works
    /// in, or gives `None` when its work ran out: a source that limits its output
    /// goes on without the result. Every other failure stays one.
    pub(crate) fn within<T>(
        &mut self,
        share: usize,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        let share = share.min(self.share);
        let outer = (
            std::mem::replace(&mut self.share, share),
            std::mem::take(&mut self.ran_out),
        );
        let result = work(self);
        let ran_out = std::mem::replace(&mut self.ran_out, outer.1);
        self.share = outer.0.saturating_sub(share.saturating_sub(self.share));
        match (result, ran_out) {
            (Ok(value), _) => Ok(Some(value)),
            (Err(_), true) if self.accounts && !self.fails_past_allowance => Ok(None),
            (Err(error), _) => Err(error),
        }
    }

    /// Scores one observation. In a source that ran out of work, one that costs
    /// more than its share is given up once the costly parts of all of them came
    /// to half of the allowance, so that they leave the rest enough.
    pub(crate) fn observation<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        self.on(Account::Scoring, |budget| {
            budget.within(budget.bounds.observation_work, work)
        })
    }

    /// Links what was scored: on the scoring account, or for a source that spent
    /// it on what is left to report.
    pub(crate) fn linking<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        if self.scoring_spent {
            // Half, as the matches and actions shown need the rest.
            self.reporting(1, 2, work)
        } else {
            self.on(Account::Scoring, |budget| budget.within(usize::MAX, work))
        }
    }

    /// Reports `parts` of the `left` things still to report. In a source that ran
    /// out of work each may use its share of what is left, so that none takes
    /// what the others need.
    pub(crate) fn reporting<T>(
        &mut self,
        parts: usize,
        left: usize,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        let most = (self.bounds.work / 4).saturating_sub(self.report);
        let share = (most / left.max(1)).saturating_mul(parts);
        // One that starts before the source runs out has what is left until then.
        let shared = self.work_bytes.load(Ordering::Relaxed);
        let share = share.saturating_add(self.bounds.work.saturating_sub(shared));
        self.on(Account::Report, |budget| budget.within(share, work))
    }

    /// What an observation may cost to read for its actions and to build its record, once
    /// the source ran out of work. Its size does not count its call ID, which has no bound
    /// of its own and is read twice at most.
    pub(crate) fn own_share(&self, observation: &CanonicalObservationV2) -> usize {
        let id = observation.correlation().call_id();
        let id = id.map_or(0, |id| id.value().len());
        self.per_byte()
            .saturating_mul(observation.retained_byte_len())
            .saturating_add(self.least_share())
            .saturating_add(id.saturating_mul(2))
    }

    /// [`Self::own_share`] of an observation that holds nothing.
    pub(crate) fn least_share(&self) -> usize {
        self.per_byte().saturating_mul(self.bounds.own_floor)
    }

    fn per_byte(&self) -> usize {
        self.bounds.own_work + self.bounds.own_pattern_work * self.action_patterns
    }

    /// Works on one observation within what is left of its `share`, which no other
    /// can use up, or gives `None` where that does not suffice.
    pub(crate) fn own<T>(
        &mut self,
        share: &mut usize,
        work: impl FnOnce(&mut Self) -> Result<T, ProcessingError>,
    ) -> Result<Option<T>, ProcessingError> {
        // What the source has left of its allowance is for all, as before.
        let shared = self.work_bytes.load(Ordering::Relaxed);
        let shared = self.bounds.work.saturating_sub(shared);
        self.on(Account::Own, |budget| {
            let result = budget.within(share.saturating_add(shared), work);
            let used = usize::MAX - budget.share;
            *share = share.saturating_sub(used.saturating_sub(shared));
            result
        })
    }

    /// Makes a reading that the source is not charged for: on a budget of its own, or for
    /// one observation of a source that ran out of work, within the observation's share.
    pub(crate) fn beside<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        if self.account == Account::Own && self.is_exhausted() {
            read(self)
        } else {
            read(&mut self.detached())
        }
    }

    /// Whether the work under way was refused a charge.
    pub(crate) fn ran_out(&self) -> bool {
        self.ran_out
    }

    /// Whether another record gets its context. In a source that ran out of work it
    /// takes half of what is kept for reporting, and the rest is for excerpts.
    pub(crate) fn keeps_context(&self) -> bool {
        !self.is_exhausted() || self.report < self.bounds.work / 8
    }

    /// Matches that keep their evidence once the source shows less. One that ran
    /// out of work shows fewer, because it has little left to redact them.
    pub(crate) fn kept_matches(&self) -> usize {
        if self.is_exhausted() {
            self.bounds.kept_matches / 4
        } else {
            self.bounds.kept_matches
        }
    }

    /// The level at which the process chains of these levels fit what a source
    /// past its bounds shows of them, which is less when it ran out of work.
    pub(crate) fn chain_level(&self, levels: impl Iterator<Item = Level>) -> Level {
        let kept = self.bounds.kept_chains;
        let kept = if self.is_exhausted() { kept / 4 } else { kept };
        super::retention::fit_levels(levels.collect(), kept)
    }

    /// Whether the source has used its work allowance.
    pub(crate) fn is_exhausted(&self) -> bool {
        self.work_bytes.load(Ordering::Relaxed) > self.bounds.work
    }

    pub(crate) fn consume(&mut self, items: usize, bytes: usize) -> Result<(), ProcessingError> {
        self.charge(bytes)?;
        let next_items = self
            .items
            .checked_add(items)
            .ok_or(ProcessingError::Bounds)?;
        let next_bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(ProcessingError::Bounds)?;
        let Some(past) = self.past_bounds(next_items, next_bytes) else {
            self.full = true;
            return Err(ProcessingError::Bounds);
        };
        if self.counts_whole {
            self.whole.0 = self.whole.0.saturating_add(items);
            self.whole.1 = self.whole.1.saturating_add(bytes);
            if self.whole.0 > self.bounds.projection_items
                || self.whole.1 > self.bounds.compatibility_bytes
            {
                // A caller with a smaller scan to make instead has no use for a
                // selection.
                if self.limiting && self.accounts {
                    // Nothing built of them is kept, so none of it counts.
                    self.items = self.items.saturating_sub(self.whole.0 - items);
                    self.bytes = self.bytes.saturating_sub(self.whole.1 - bytes);
                    (self.whole, self.counts_whole) = ((0, 0), false);
                    self.chains_limited = true;
                }
                return Err(ProcessingError::Bounds);
            }
        }
        self.limited |= past;
        self.items = next_items;
        self.bytes = next_bytes;
        Ok(())
    }

    pub(crate) fn validate_text(value: &str) -> Result<(), ProcessingError> {
        if value.len() > MAX_COMPATIBILITY_STRING_BYTES {
            Err(ProcessingError::Bounds)
        } else {
            Ok(())
        }
    }

    pub(crate) fn retain_text(&mut self, value: &str) -> Result<(), ProcessingError> {
        Self::validate_text(value)?;
        self.consume(0, value.len())
    }
}

/// No error carries source data, rule text, or an underlying error's Display.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ProcessingError {
    /// The source's canonical observations are not valid.
    InvalidSource,
    /// Two observations share an ID.
    DuplicateObservation,
    /// A processing bound or option bound was exceeded.
    Bounds,
    /// Evaluation failed.
    Evaluation,
    /// An Event 3.0 projection failed.
    Projection,
}
impl ProcessingError {
    /// Closed, content-free code; also the Display text.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidSource => "canonical_invalid_source",
            Self::DuplicateObservation => "canonical_duplicate_observation",
            Self::Bounds => "canonical_processing_bounds",
            Self::Evaluation => "canonical_evaluation_failed",
            Self::Projection => "event3_projection_failed",
        }
    }
}
impl fmt::Display for ProcessingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ProcessingError {}

/// Whether an evaluation saw everything its rules target.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EvaluationCompletion {
    /// Every enabled rule could observe its target.
    Complete,
    /// At least one [`VisibilityLimit`] applies.
    VisibilityLimited,
}

/// Closed, content-free reason a successful evaluation is `VisibilityLimited`.
/// A source is limited exactly when at least one reason is present.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[non_exhaustive]
pub enum VisibilityLimit {
    /// The source instance could not be verified, so grouping is unavailable.
    UnverifiedSourceInstance,
    /// Some observations carry no session identity.
    MissingSessionIdentity,
    /// A detector reported observations it could not evaluate.
    DetectorNotEvaluated,
    /// Process-chain evaluation lacked tool time or tool-call capability.
    ProcessCapabilityUnavailable,
    /// Scan control's cancellation flag stopped evaluation; sessions it had
    /// not finished were not evaluated.
    Cancelled,
    /// Scan control's deadline stopped evaluation; sessions it had not
    /// finished were not evaluated.
    DeadlineExceeded,
    /// More actions matched than the source keeps records of
    /// ([`OutputOmissions::action_records`]), or it ran out of work before all of
    /// them were read ([`OutputOmissions::unread_observations`]). Every session is
    /// scored from all of its observations that were evaluated.
    ActionRecordsOmitted,
    /// More process chains matched than the source reports events of. All were
    /// evaluated, and every session keeps the most severe, unless the source ran
    /// out of work and its call costs more to read again than its share
    /// ([`OutputOmissions::process_events`]).
    ProcessEventsOmitted,
}
impl VisibilityLimit {
    /// The limit's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedSourceInstance => "unverified_source_instance",
            Self::MissingSessionIdentity => "missing_session_identity",
            Self::DetectorNotEvaluated => "detector_not_evaluated",
            Self::ProcessCapabilityUnavailable => "process_capability_unavailable",
            Self::Cancelled => "scan_cancelled",
            Self::DeadlineExceeded => "scan_deadline_exceeded",
            Self::ActionRecordsOmitted => "action_records_omitted",
            Self::ProcessEventsOmitted => "process_events_omitted",
        }
    }
}

/// What a completely evaluated source matched but does not show, because it
/// would retain more than its bounds
/// ([`EvaluationWorkBudget::limiting_output`]). Rules, scores and chains were
/// decided from every match.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct OutputOmissions {
    /// Rule matches whose evidence no session detection event shows. An event
    /// marks them with `evidence_omitted`, which counts evidence items instead.
    pub evidence_matches: usize,
    /// Actions without a record.
    pub action_records: usize,
    /// Process-chain detections without an event: repeats of a rule in a session
    /// whose chains or other matches are shown.
    pub process_events: usize,
    /// Observations whose actions, or the chains they complete, were not read,
    /// because the source ran out of work. Those that a session rule matched are counted in `action_records`
    /// too; an action that only the action view finds, or a chain of actions
    /// through them, can be missing without being counted there. The source's
    /// coverage is partial then.
    pub unread_observations: usize,
    /// Action records that show less than they would alone: without their context, or
    /// without that and their excerpts. They keep their coordinates, rules, score,
    /// destination facts and identity.
    pub shortened_action_records: usize,
    /// Action records that lost the link to their session record, because
    /// building the links of the source failed. An action that has no record to
    /// name is not counted: its finding has no link, and nothing was omitted.
    pub unlinked_action_records: usize,
    /// Whether the source's activity and MCP usage events are left out, because
    /// they could not be built. Its coverage is partial then.
    pub activity: bool,
}
impl OutputOmissions {
    /// Whether everything is shown.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The instance is an opaque, caller-verified identity, not a path or a session
/// string. None means unverifiable scope and disables cross-observation grouping.
/// Never combine acquisitions from unrelated instances in this slice.
pub struct CanonicalSourceInput<'a> {
    pub client: ClientId,
    pub source_id: &'a str,
    pub source_instance: Option<&'a CorrelationId>,
    pub observations: &'a [CanonicalObservationV2],
}

/// Accounting, not a synthetic finding or a legacy baseline snapshot.
#[derive(Default)]
pub struct CanonicalActivity {
    pub observation_counts: BTreeMap<String, u64>,
    pub tool_names: Vec<String>,
}

pub struct CanonicalSessionEvaluation {
    pub(crate) session_id: Option<CorrelationId>,
    pub(crate) rules: RuleV1SessionEvaluation,
    pub(crate) processes: Option<ProcessChainSessionEvaluation>,
    pub(crate) event_time: Option<String>,
    pub(crate) tool_name: Option<String>,
    pub(crate) activity: CanonicalActivity,
    pub(crate) completion: EvaluationCompletion,
    pub(crate) action_findings: Vec<super::ActionFinding>,
}
impl CanonicalSessionEvaluation {
    pub fn action_findings(&self) -> &[super::ActionFinding] {
        &self.action_findings
    }
    pub fn rule_ids(&self) -> &[String] {
        self.rules.effective_rule_ids()
    }
    pub fn risk_contributions(&self) -> &[telltale_schema::scoring::RiskContribution] {
        self.rules.compatibility_contributions()
    }
    pub fn rule_score(&self) -> u64 {
        self.rules.compatibility_score()
    }
    pub fn session_id(&self) -> Option<&CorrelationId> {
        self.session_id.as_ref()
    }
    pub fn detectors(&self) -> &[RuleV1DetectorSessionEvaluation] {
        self.rules.detectors()
    }
    pub fn process_results(&self) -> &[super::DetectorResult] {
        self.processes.as_ref().map_or(&[], |p| p.results())
    }
    pub fn activity(&self) -> &CanonicalActivity {
        &self.activity
    }
    pub fn completion(&self) -> EvaluationCompletion {
        self.completion
    }
}

pub struct CanonicalSourceEvaluation {
    pub(crate) work_bytes: Arc<AtomicUsize>,
    pub(crate) bounds: SourceBounds,
    pub(crate) client: ClientId,
    pub(crate) source_id: String,
    source_instance: Option<CorrelationId>,
    pub(crate) sessions: Vec<CanonicalSessionEvaluation>,
    completion: EvaluationCompletion,
    visibility_limits: BTreeSet<VisibilityLimit>,
    pub(crate) tokenized: bool,
    interruption: Option<ScanStop>,
    /// Whether projection may show less than its bounds hold.
    pub(crate) limits_output: bool,
    /// Whether the process chains shown are a selection already.
    pub(crate) chains_limited: bool,
    /// Whether projection has work of its own once the source ran out.
    pub(crate) shows_what_it_scored: bool,
    pub(crate) omissions: OutputOmissions,
    unevaluated: Vec<String>,
}
impl CanonicalSourceEvaluation {
    /// The IDs of the observations some rule did not read, because the source
    /// ran out of work or because one costs more than its share. Findings hold
    /// what was read, and [`VisibilityLimit::DetectorNotEvaluated`] applies.
    /// Empty unless the budget limits output.
    pub fn unevaluated(&self) -> &[String] {
        &self.unevaluated
    }

    /// Action records this evaluation left out or shortened. Omitted evidence
    /// is known once events are projected
    /// ([`ProjectedSource::omissions`](super::ProjectedSource::omissions)).
    pub fn omissions(&self) -> OutputOmissions {
        self.omissions
    }
    /// Set when scan control stopped this evaluation. `sessions` then holds
    /// only sessions evaluated before the stop, completion is
    /// `VisibilityLimited` with the stop's limit, and no action finding keeps
    /// a replay identity: its uniqueness across the source is unproven.
    pub fn interruption(&self) -> Option<ScanStop> {
        self.interruption
    }
    pub fn source_instance(&self) -> Option<&CorrelationId> {
        self.source_instance.as_ref()
    }
    pub fn source_id(&self) -> &str {
        &self.source_id
    }
    pub fn sessions(&self) -> &[CanonicalSessionEvaluation] {
        &self.sessions
    }
    /// The evaluated sessions by their session ID, compared as it is written.
    pub fn sessions_by_id(&self) -> SessionsById<'_> {
        let mut sessions = BTreeMap::new();
        for session in &self.sessions {
            if let Some(id) = session.session_id() {
                sessions
                    .entry(super::event3::correlation_key(id))
                    .or_insert(session);
            }
        }
        SessionsById(sessions)
    }
    pub fn completion(&self) -> EvaluationCompletion {
        self.completion
    }
    pub fn visibility_limits(&self) -> &BTreeSet<VisibilityLimit> {
        &self.visibility_limits
    }
}

/// Evaluated sessions by ID, so that each of many IDs costs one search.
pub struct SessionsById<'a>(BTreeMap<(u8, &'a str), &'a CanonicalSessionEvaluation>);

impl<'a> SessionsById<'a> {
    pub fn get(&self, id: &CorrelationId) -> Option<&'a CanonicalSessionEvaluation> {
        self.0.get(&super::event3::correlation_key(id)).copied()
    }

    /// Whether a session has the same ID as written, from the other origin.
    pub fn collides(&self, id: &CorrelationId) -> bool {
        let (origin, value) = super::event3::correlation_key(id);
        self.0.contains_key(&(1 - origin, value))
    }
}

/// Evaluates both rule families over exactly the same source-scoped ordering.
/// Errors discard the entire source result. No I/O, persistence, allowlisting,
/// or production routing occur here, and no clock is read unless a work budget
/// carries a [`ScanControl`] deadline.
pub fn evaluate_source(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    evaluate_source_with_work_budget(input, rules, process, &EvaluationWorkBudget::default())
}

/// Evaluate the compatibility and action views in the same source invocation.
/// Options control bounded supplementary context, not detector or replay inputs.
pub fn evaluate_source_with_options(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    options: &super::DetailedEvaluationOptions,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    evaluate_source_with_options_and_work_budget(
        input,
        rules,
        process,
        options,
        &EvaluationWorkBudget::default(),
    )
}

pub fn evaluate_source_with_work_budget(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    work: &EvaluationWorkBudget,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    evaluate_source_inner(input, rules, process, None, work, None)
}

/// Same-pass action findings and the caller-owned work budget. The budget is
/// not refunded and is independent of detector or replay inputs.
pub fn evaluate_source_with_options_and_work_budget(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    options: &super::DetailedEvaluationOptions,
    work: &EvaluationWorkBudget,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    options.validate()?;
    evaluate_source_inner(input, rules, process, Some(options), work, None)
}

/// Experimental: evaluate observations tokenized under `tokens`'
/// configuration (see `super::tokenization`), with or without action
/// findings. Default entry points never tokenize.
pub fn evaluate_source_tokenized(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    options: Option<&super::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
    tokens: super::tokenization::TokenizedObservations<'_>,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    if let Some(options) = options {
        options.validate()?;
    }
    evaluate_source_inner(input, rules, process, options, work, Some(tokens))
}

/// One evaluated session, its actions and its limits. Its action findings hold
/// only process-chain results until the source's actions are finished.
struct SessionOutcome<'a> {
    session: CanonicalSessionEvaluation,
    actions: Option<super::actions::SessionActions<'a>>,
    limits: Vec<VisibilityLimit>,
    /// Process-chain action records without the context the caller asked for.
    shortened: usize,
    /// The observations that were not scored, or not completely.
    unevaluated: Vec<&'a CanonicalObservationV2>,
}

/// The adapter every observation of the source names.
pub(super) fn adapter_type(
    client: ClientId,
    source_id: &str,
) -> Result<&'static str, ProcessingError> {
    match NativeSource::lookup(client, source_id) {
        Some(source) => Ok(source.adapter_type()),
        // A client's hook journal: host-fed, never discovered.
        #[cfg(feature = "hook-journal")]
        None if client.owns_hook_journal(source_id) => Ok(ClientId::HOOK_JOURNAL_ADAPTER_TYPE),
        None => Err(ProcessingError::InvalidSource),
    }
}

/// How a session was read, as far as its limits depend on it.
pub(super) struct SessionRead {
    pub(super) verified: bool,
    /// Whether some of its observations were not scored, or not completely.
    pub(super) unevaluated: bool,
    /// Whether its process chains were read.
    pub(super) process: bool,
}

/// What a session says of itself beside its findings. `K` orders its
/// observations, which may be added in any order.
pub(super) struct SessionSummary<K> {
    session_id: Option<CorrelationId>,
    counts: BTreeMap<String, u64>,
    tools: BTreeSet<String>,
    /// The last time an observation names, and the first tool.
    last_time: Option<(K, String)>,
    first_tool: Option<(K, String)>,
    process_unavailable: bool,
}

impl<K> Default for SessionSummary<K> {
    fn default() -> Self {
        Self {
            session_id: None,
            counts: BTreeMap::new(),
            tools: BTreeSet::new(),
            last_time: None,
            first_tool: None,
            process_unavailable: false,
        }
    }
}

impl<K: Copy + Ord> SessionSummary<K> {
    pub(super) fn add(
        &mut self,
        key: K,
        observation: &CanonicalObservationV2,
    ) -> Result<(), ProcessingError> {
        if self.session_id.is_none() {
            self.session_id = observation.session_id().cloned();
        }
        *self
            .counts
            .entry(format!(
                "{}.{}",
                observation.kind().as_str(),
                observation.stage().as_str()
            ))
            .or_default() += 1;
        let time = observation.occurred_at();
        if let Some(time) = time
            && self.last_time.as_ref().is_none_or(|(last, _)| key > *last)
        {
            self.last_time = Some((key, time.as_str().to_owned()));
        }
        let ObservationBody::Tool(tool) = observation.body() else {
            return Ok(());
        };
        self.process_unavailable |= time.is_none()
            || observation
                .capability_context()
                .map(|c| c.resolve(CapabilityId::ToolCall))
                != Some(CapabilityAvailability::Supported);
        if let Some(name) = tool.name() {
            RetentionBudget::validate_text(name)?;
            if !self.tools.contains(name) {
                self.tools.insert(name.to_owned());
            }
            if self
                .first_tool
                .as_ref()
                .is_none_or(|(first, _)| key < *first)
            {
                self.first_tool = Some((key, name.to_owned()));
            }
        }
        Ok(())
    }

    /// The limits that apply to the session, some of whose observations a rule may
    /// not have evaluated.
    pub(super) fn limits(&self, read: SessionRead, not_evaluated: bool) -> Vec<VisibilityLimit> {
        [
            (!read.verified, VisibilityLimit::UnverifiedSourceInstance),
            (
                self.session_id.is_none(),
                VisibilityLimit::MissingSessionIdentity,
            ),
            (
                read.unevaluated || not_evaluated,
                VisibilityLimit::DetectorNotEvaluated,
            ),
            (
                read.process && self.process_unavailable,
                VisibilityLimit::ProcessCapabilityUnavailable,
            ),
        ]
        .into_iter()
        .filter_map(|(applies, limit)| applies.then_some(limit))
        .collect()
    }

    /// The session's evaluation, with the limits that apply to it.
    pub(super) fn finish(
        self,
        read: SessionRead,
        rules: RuleV1SessionEvaluation,
        processes: Option<ProcessChainSessionEvaluation>,
        action_findings: Vec<super::ActionFinding>,
        budget: &mut RetentionBudget,
    ) -> Result<(CanonicalSessionEvaluation, Vec<VisibilityLimit>), ProcessingError> {
        let not_evaluated = rules
            .detectors()
            .iter()
            .any(|d| d.not_evaluated_count() != 0);
        let limits = self.limits(read, not_evaluated);
        for name in &self.tools {
            budget.retain_text(name)?;
        }
        if let Some(session_id) = &self.session_id {
            budget.retain_text(session_id.value())?;
        }
        let event_time = self.last_time.map(|(_, time)| time);
        if let Some(value) = &event_time {
            budget.retain_text(value)?;
        }
        let tool_name = self.first_tool.map(|(_, name)| name);
        if let Some(value) = &tool_name {
            budget.retain_text(value)?;
        }
        let session = CanonicalSessionEvaluation {
            session_id: self.session_id,
            event_time,
            tool_name,
            activity: CanonicalActivity {
                observation_counts: self.counts,
                tool_names: self.tools.into_iter().collect(),
            },
            rules,
            processes,
            completion: if limits.is_empty() {
                EvaluationCompletion::Complete
            } else {
                EvaluationCompletion::VisibilityLimited
            },
            action_findings,
        };
        Ok((session, limits))
    }
}

fn evaluate_source_inner<'a>(
    input: CanonicalSourceInput<'a>,
    rules: &'a RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    detailed: Option<&'a super::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
    tokens: Option<super::tokenization::TokenizedObservations<'_>>,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    let bounds = work.bounds();
    if input.observations.len() > bounds.observations {
        return Err(ProcessingError::Bounds);
    }
    let adapter_type = adapter_type(input.client, input.source_id)?;
    if let Some(instance) = input.source_instance {
        RetentionBudget::validate_text(instance.value())?;
    }
    let mut seen = BTreeSet::new();
    let mut retained_bytes = 0usize;
    for observation in input.observations {
        retained_bytes = retained_bytes
            .checked_add(observation.bounded_byte_len())
            .filter(|bytes| *bytes <= bounds.canonical_retained)
            .ok_or(ProcessingError::Bounds)?;
        if observation.source().adapter_id() != input.source_id
            || observation.source().adapter_type() != adapter_type
        {
            return Err(ProcessingError::InvalidSource);
        }
        if !seen.insert(observation.observation_id()) {
            return Err(ProcessingError::DuplicateObservation);
        }
        if let Some(session_id) = observation.session_id() {
            RetentionBudget::validate_text(session_id.value())?;
        }
    }
    let tokens = tokens
        .map(|tokens| super::tokenization::SourceTokens::new(tokens, input.observations))
        .transpose()?;
    let mut budget = work.retention(tokens.is_some(), input.source_id, input.source_instance)?;
    budget.action_patterns = pattern_weights(rules.action_export());
    let actions = detailed
        .map(|options| {
            super::actions::ActionEvaluator::new(
                rules.action_export(),
                &rules.action_rules,
                options,
                tokens.as_ref().map(|tokens| tokens.identity()),
            )
        })
        .transpose()?;
    // Evaluates one session as a unit; the caller keeps it only when scan
    // control did not stop during it.
    let evaluate_session = |observations: &[&'a CanonicalObservationV2],
                            budget: &mut RetentionBudget|
     -> Result<SessionOutcome<'_>, ProcessingError> {
        let rule_result =
            evaluate_rule_v1_session_with_tokens(rules, observations, budget, tokens.as_ref())
                .map_err(|error| error.processing_error())?;
        let session_actions = actions
            .as_ref()
            .map(|actions| {
                budget.on(Account::Detail, |budget| {
                    actions.evaluate(observations, budget, tokens.as_ref())
                })
            })
            .transpose()?;
        // Match precedence is presentation only: it cannot erase an error.
        if rule_result
            .detectors()
            .iter()
            .any(|d| d.detector_error_count() != 0)
        {
            return Err(ProcessingError::Evaluation);
        }
        let processes = process
            .map(|(rules, config)| {
                budget.whole(|budget| {
                    evaluate_tool_process_chain_views(
                        rules,
                        observations,
                        &config.context,
                        &session_config(config, detailed),
                        budget,
                        detailed.is_some(),
                    )
                })
            })
            .transpose()
            .map_err(processing_error)?;
        let unevaluated = rule_result
            .unevaluated()
            .iter()
            .chain(processes.iter().flat_map(|chains| chains.unevaluated()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|at| observations[*at])
            .collect::<Vec<_>>();
        let mut action_findings = Vec::new();
        let mut shortened = 0;
        if let (Some(options), Some(processes)) = (detailed, processes.as_ref())
            && !budget.chains_limited()
        {
            let results = processes.detailed_results();
            match super::actions::process_findings(results, observations, options, budget) {
                Ok(found) => (action_findings, shortened) = found,
                Err(_) if budget.chains_limited() => {}
                Err(error) => return Err(error),
            }
        }
        let mut summary = SessionSummary::default();
        for (index, observation) in observations.iter().enumerate() {
            summary.add(index, observation)?;
        }
        let read = SessionRead {
            verified: input.source_instance.is_some(),
            unevaluated: !unevaluated.is_empty(),
            process: process.is_some(),
        };
        let (session, session_limits) =
            summary.finish(read, rule_result, processes, action_findings, budget)?;
        Ok(SessionOutcome {
            session,
            actions: session_actions,
            limits: session_limits,
            shortened,
            unevaluated,
        })
    };
    let mut outcome = SourceOutcome::default();
    let mut replay_counts = BTreeMap::new();
    let mut interruption = None;
    // Control applies from here, so a stop never fails the source-wide charges above.
    budget.control(Some(work));
    let groups = group_sessions(input.observations, input.source_instance.is_some());
    let mut evaluated_actions = Vec::new();
    let mut unevaluated = Vec::new();
    for observations in &groups {
        if let Some(stop) = budget.check_stop() {
            interruption = Some(stop);
            break;
        }
        let evaluated = evaluate_session(observations, &mut budget);
        // Work interrupted inside the session may have failed or been absorbed
        // as unevaluated; either way the session is unfinished and discarded.
        if let Some(stop) = budget.stopped() {
            interruption = Some(stop);
            break;
        }
        let SessionOutcome {
            session,
            actions,
            limits,
            shortened,
            unevaluated: not_scored,
        } = evaluated?;
        unevaluated.extend(not_scored.iter().map(|o| o.observation_id().to_owned()));
        outcome.omissions.shortened_action_records += shortened;
        if let Some(mut actions) = actions {
            for (identity, count) in std::mem::take(&mut actions.replay_counts) {
                *replay_counts.entry(identity).or_insert(0usize) += count;
            }
            evaluated_actions.push((observations.as_slice(), actions));
        }
        outcome.add(session, limits);
    }
    // Finishing the evaluated sessions always completes, stopped or not.
    budget.control(None);
    let views = groups
        .iter()
        .map(|observations| HeldObservations(observations))
        .collect::<Vec<_>>();
    if budget.is_limited() {
        outcome.find_links(rules, &views, &mut budget)?;
    }
    let unread = match &actions {
        Some(_) => count_unread(&outcome.sessions, &evaluated_actions),
        None => None,
    };
    let mut unread_chains = 0;
    if let Some(process) = process.filter(|_| budget.chains_limited()) {
        unread_chains = outcome.select_chains(process, detailed, &views, &mut budget)?;
    }
    if budget.is_limited() {
        outcome.retain_matches(&views, &mut budget)?;
    }
    if let Some(evaluator) = &actions {
        let mut retained = evaluator.finish(evaluated_actions, &mut budget)?;
        let unread_records = unread.map_or(0, |(records, _)| records);
        retained.omitted += unread_records + unread_chains;
        outcome.keep_actions(retained, unread.map(|(_, observations)| observations));
    }
    if let Some(stop) = interruption {
        outcome.limit(stop.visibility_limit());
    }
    // These clones are safe because their byte capacity was consumed above.
    if detailed.is_some() {
        for finding in outcome
            .sessions
            .iter_mut()
            .flat_map(|s| &mut s.action_findings)
        {
            // An unevaluated session could repeat any candidate, so no replay
            // identity of an interrupted source is proven unique.
            if interruption.is_some()
                || unread.is_some()
                || finding
                    .replay_identity()
                    .is_some_and(|identity| replay_counts.get(identity.as_str()) != Some(&1))
            {
                finding.clear_replay_identity();
            }
        }
    }
    Ok(outcome.evaluation(
        &SourceIdentity {
            client: input.client,
            source_id: input.source_id,
            instance: input.source_instance,
        },
        work,
        &budget,
        interruption,
        unevaluated,
    ))
}

/// The process-chain rules of a scan and how they are read.
pub(super) type ProcessRules<'r> = (&'r CompiledProcessChainRules, &'r ProcessChainConfig);

/// One session as the end of its source reads it, when it is known what the
/// source shows.
pub(super) trait SourceSession: ReadSession {
    fn session_id(&self) -> Option<&CorrelationId>;

    /// See [`shown_matches`].
    fn shown_matches(
        &self,
        process: ProcessRules<'_>,
        index: usize,
        wanted: &BTreeSet<usize>,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(usize, ShownMatch)>, ProcessingError>;

    /// See [`super::actions::process_findings`].
    fn process_findings(
        &self,
        chains: ReportedChains<'_>,
        options: &super::DetailedEvaluationOptions,
        budget: &mut RetentionBudget,
    ) -> Result<(Vec<super::ActionFinding>, usize), ProcessingError>;
}

impl SourceSession for HeldObservations<'_> {
    fn session_id(&self) -> Option<&CorrelationId> {
        self.0.first()?.session_id()
    }

    fn shown_matches(
        &self,
        process: ProcessRules<'_>,
        index: usize,
        wanted: &BTreeSet<usize>,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(usize, ShownMatch)>, ProcessingError> {
        let (rules, config) = process;
        let observation = self.0[index];
        shown_matches(rules, observation, &config.context, index, wanted, budget)
    }

    fn process_findings(
        &self,
        chains: ReportedChains<'_>,
        options: &super::DetailedEvaluationOptions,
        budget: &mut RetentionBudget,
    ) -> Result<(Vec<super::ActionFinding>, usize), ProcessingError> {
        super::actions::process_findings(chains, self.0, options, budget)
    }
}

pub(super) struct SourceIdentity<'s> {
    pub(super) client: ClientId,
    pub(super) source_id: &'s str,
    pub(super) instance: Option<&'s CorrelationId>,
}

/// The sessions of a source and what is left out of them. What a source past
/// its bounds shows is chosen here, once all of its sessions are decided; a
/// `views` slice holds them in the same order.
pub(super) struct SourceOutcome {
    pub(super) sessions: Vec<CanonicalSessionEvaluation>,
    completion: EvaluationCompletion,
    visibility_limits: BTreeSet<VisibilityLimit>,
    pub(super) omissions: OutputOmissions,
}

impl Default for SourceOutcome {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            completion: EvaluationCompletion::Complete,
            visibility_limits: BTreeSet::new(),
            omissions: OutputOmissions::default(),
        }
    }
}

impl SourceOutcome {
    pub(super) fn add(
        &mut self,
        session: CanonicalSessionEvaluation,
        limits: Vec<VisibilityLimit>,
    ) {
        limits.into_iter().for_each(|limit| self.limit(limit));
        self.sessions.push(session);
    }

    pub(super) fn limit(&mut self, limit: VisibilityLimit) {
        self.completion = EvaluationCompletion::VisibilityLimited;
        self.visibility_limits.insert(limit);
    }

    /// How many matches there are to show evidence of.
    pub(super) fn matches(&self) -> usize {
        let groups = self
            .sessions
            .iter()
            .flat_map(|session| session.rules.groups());
        groups.map(|group| group.matches).sum()
    }

    /// Finds the later links of every session's chains.
    pub(super) fn find_links(
        &mut self,
        rules: &RuleV1CompatibilityPlan,
        views: &[impl SourceSession],
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        for (session, view) in self.sessions.iter_mut().zip(views) {
            // Where the work is spent, the first link of each chain is known.
            budget.on(Account::Detail, |budget| {
                budget.within(usize::MAX, |budget| {
                    session.rules.find_links(rules, view, budget)
                })
            })?;
        }
        Ok(())
    }

    /// Chooses the process chains the source shows, and gives how many of the
    /// actions they are reported as are left out.
    pub(super) fn select_chains(
        &mut self,
        process: ProcessRules<'_>,
        detailed: Option<&super::DetailedEvaluationOptions>,
        views: &[impl SourceSession],
        budget: &mut RetentionBudget,
    ) -> Result<usize, ProcessingError> {
        let chains = || self.sessions.iter().filter_map(|s| s.processes.as_ref());
        let levels = [
            budget.chain_level(chains().flat_map(|chains| chains.levels())),
            budget.chain_level(chains().flat_map(|chains| chains.detailed_levels())),
        ];
        let mut left = chains().map(|chains| chains.selected(levels)).sum();
        // The actions of sessions read before the bounds were passed are built again.
        self.omissions.shortened_action_records = 0;
        let mut unread = (0, 0);
        for (session, view) in self.sessions.iter_mut().zip(views) {
            let Some(processes) = &mut session.processes else {
                continue;
            };
            let mut read =
                |index: usize, wanted: &BTreeSet<usize>, budget: &mut RetentionBudget| {
                    view.shown_matches(process, index, wanted, budget)
                };
            let session_id = view.session_id().map(CorrelationId::value);
            processes
                .select(process.0, session_id, &mut read, levels, &mut left, budget)
                .map_err(processing_error)?;
            unread.0 += processes.levels().count() - processes.results().len();
            if let Some(options) = detailed {
                let results = processes.detailed_results();
                unread.1 += processes.detailed_levels().count() - results.results.len();
                let (findings, shortened) = view.process_findings(results, options, budget)?;
                session.action_findings = findings;
                self.omissions.shortened_action_records += shortened;
            }
        }
        self.omissions.process_events = unread.0;
        if unread.0 > 0 {
            self.limit(VisibilityLimit::ProcessEventsOmitted);
        }
        Ok(unread.1)
    }

    /// Chooses the matches that keep their evidence.
    pub(super) fn retain_matches(
        &mut self,
        views: &[impl SourceSession],
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        let matches = self
            .sessions
            .iter()
            .flat_map(|session| session.rules.groups())
            .collect::<Vec<_>>();
        let level = if budget.is_limited() {
            super::retention::fit(&matches, budget.kept_matches())
        } else {
            super::retention::whole(&matches)
        };
        let mut left = matches.iter().map(|group| group.kept(level)).sum();
        for (session, view) in self.sessions.iter_mut().zip(views) {
            session.rules.retain(level, view, &mut left, budget)?;
        }
        Ok(())
    }

    /// Takes the action records, with the number of observations that were not
    /// read for them when the source ran out of work before all were.
    pub(super) fn keep_actions(
        &mut self,
        retained: super::actions::RetainedActions,
        unread: Option<usize>,
    ) {
        for (session, mut findings) in self.sessions.iter_mut().zip(retained.sessions) {
            findings.append(&mut session.action_findings);
            session.action_findings = findings;
        }
        self.omissions.action_records = retained.omitted;
        self.omissions.unread_observations = unread.unwrap_or_default();
        self.omissions.shortened_action_records += retained.shortened;
        if retained.omitted > 0 || unread.is_some() {
            self.limit(VisibilityLimit::ActionRecordsOmitted);
        }
    }

    pub(super) fn evaluation(
        self,
        source: &SourceIdentity<'_>,
        work: &EvaluationWorkBudget,
        budget: &RetentionBudget,
        interruption: Option<ScanStop>,
        unevaluated: Vec<String>,
    ) -> CanonicalSourceEvaluation {
        CanonicalSourceEvaluation {
            work_bytes: budget.work_bytes.clone(),
            bounds: budget.bounds,
            client: source.client,
            source_id: source.source_id.to_owned(),
            source_instance: source.instance.cloned(),
            sessions: self.sessions,
            completion: self.completion,
            visibility_limits: self.visibility_limits,
            tokenized: budget.tokenized,
            interruption,
            limits_output: work.limits_output,
            chains_limited: budget.chains_limited(),
            shows_what_it_scored: work.shows_what_it_scored(),
            omissions: self.omissions,
            unevaluated,
        }
    }
}

pub(super) fn processing_error(error: DetectionError) -> ProcessingError {
    match error {
        DetectionError::InvalidBounds => ProcessingError::Bounds,
        _ => ProcessingError::Evaluation,
    }
}

/// How many of the observations that were not read for actions a rule matched, and how
/// many were not read, or `None` for a source whose actions were all read.
fn count_unread(
    sessions: &[CanonicalSessionEvaluation],
    evaluated: &[(
        &[&CanonicalObservationV2],
        super::actions::SessionActions<'_>,
    )],
) -> Option<(usize, usize)> {
    let (mut matched, mut unread) = (0, 0);
    for (session, (_, actions)) in sessions.iter().zip(evaluated) {
        if !actions.unread.is_empty() {
            let occurrences = session.rules.occurrences(None);
            matched += occurrences.intersection(&actions.unread).count();
            unread += actions.unread.len();
        }
    }
    (unread > 0).then_some((matched, unread))
}

/// The chain links an evaluation of `observations` found whose first step is one of
/// `earlier` and whose last one is not, as [`DetectionMatches::shown`] has them.
///
/// [`DetectionMatches::shown`]: super::DetectionMatches::shown
#[doc(hidden)]
pub fn links_begun_in(
    observations: &[CanonicalObservationV2],
    evaluation: &CanonicalSourceEvaluation,
    earlier: &BTreeSet<&str>,
) -> Vec<[u8; 16]> {
    let groups = group_sessions(observations, evaluation.source_instance.is_some());
    let mut begun = Vec::new();
    for (observations, session) in groups.iter().zip(&evaluation.sessions) {
        let is_earlier = |at: &usize| {
            let observation = observations.get(*at);
            observation.is_some_and(|step| earlier.contains(step.observation_id()))
        };
        for (steps, id) in &session.rules.link_ids().links {
            let ends = steps.iter().min().zip(steps.iter().max());
            if ends.is_some_and(|(first, last)| is_earlier(first) && !is_earlier(last)) {
                begun.push(*id);
            }
        }
    }
    begun
}

/// Ordering owner for both evaluators. Unknown scopes are singleton groups.
/// Equal times use source ordering, then child ordinal, then stable caller order;
/// no filesystem location or acquisition clock participates.
pub(crate) fn group_sessions(
    observations: &[CanonicalObservationV2],
    verified_source: bool,
) -> Vec<Vec<&CanonicalObservationV2>> {
    let mut groups: BTreeMap<(u8, &str), Vec<&CanonicalObservationV2>> = BTreeMap::new();
    for observation in observations {
        let key = match (verified_source, observation.session_id()) {
            (true, Some(session)) => (
                match session.origin() {
                    CorrelationOrigin::SourceReported => 0,
                    CorrelationOrigin::TelltaleOriginated => 1,
                },
                session.value(),
            ),
            _ => (2, observation.observation_id()),
        };
        groups.entry(key).or_default().push(observation);
    }
    let mut groups = groups.into_values().collect::<Vec<_>>();
    for group in &mut groups {
        order_canonical_session_observations(group);
    }
    groups
}

/// Internal shared ordering for an already source/session-scoped slice. Does
/// not establish scope or historical equality. Remaining ties are stable.
#[doc(hidden)]
pub fn order_canonical_session_observations<T: std::borrow::Borrow<CanonicalObservationV2>>(
    observations: &mut [T],
) {
    observations.sort_by_key(|value| {
        let o = value.borrow();
        (
            o.occurred_at().is_none(),
            o.occurred_at()
                .and_then(|t| OffsetDateTime::parse(t.as_str(), &Rfc3339).ok()),
            o.sequence().or(o.source().source_sequence()),
            o.identity_basis().child_ordinal(),
        )
    });
}

#[cfg(test)]
mod tests;
