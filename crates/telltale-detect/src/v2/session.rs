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
use super::process_chain::{ProcessChainSessionEvaluation, evaluate_tool_process_chain_views};
use super::rule_v1::{
    RuleV1DetectorSessionEvaluation, RuleV1SessionEvaluation, evaluate_rule_v1_session_with_tokens,
};
use crate::process_chain::ProcessChainConfig;
use crate::process_chain_session::ProcessChainSessionConfig;

// Per-source floors. Each scales with the bytes read from a JSONL session
// source; see `SourceScale`.
pub const MAX_SOURCE_OBSERVATIONS: usize = 65_536;
pub const MAX_PROJECTION_ITEMS: usize = 4096;
pub const MAX_COMPATIBILITY_STRING_BYTES: usize =
    telltale_schema::observation::LOCAL_MAX_STRING_BYTES;
pub const MAX_COMPATIBILITY_RETAINED_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVALUATION_BYTE_VISITS: usize = 256 * 1024 * 1024;

/// One source's bounds: each per-source floor scaled by `SourceScale`.
/// `MAX_COMPATIBILITY_STRING_BYTES` bounds one value and does not scale.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SourceBounds {
    pub(crate) work: usize,
    pub(crate) observations: usize,
    pub(crate) canonical_retained: usize,
    pub(crate) projection_items: usize,
    pub(crate) compatibility_bytes: usize,
}

impl SourceBounds {
    pub(crate) fn new(scale: SourceScale) -> Self {
        Self {
            work: scale.apply(MAX_EVALUATION_BYTE_VISITS),
            observations: scale.apply(MAX_SOURCE_OBSERVATIONS),
            canonical_retained: scale.apply(MAX_CANONICAL_RETAINED_BYTES),
            projection_items: scale.apply(MAX_PROJECTION_ITEMS),
            compatibility_bytes: scale.apply(MAX_COMPATIBILITY_RETAINED_BYTES),
        }
    }
}

/// A source-scoped work counter shared by authoritative evaluation, optional
/// policy comparison, and projection. Reusing it never refunds charged work.
/// Independently bounded supplementary readings do not charge this counter.
/// The default holds every bound at its floor.
#[derive(Default)]
pub struct EvaluationWorkBudget {
    used: Arc<AtomicUsize>,
    scale: SourceScale,
    probe: ControlProbe,
}

impl EvaluationWorkBudget {
    /// A budget whose bounds scale with the bytes read from the source.
    pub fn for_source(scale: SourceScale) -> Self {
        Self {
            used: Arc::default(),
            scale,
            probe: ControlProbe::default(),
        }
    }

    /// Let evaluation under this budget stop cooperatively when `control`
    /// says so. An interrupted evaluation keeps only the sessions it finished
    /// and reports the stop (see [`CanonicalSourceEvaluation::interruption`]).
    /// Charges made through [`Self::charge`] are not interrupted.
    pub fn with_control(mut self, control: ScanControl) -> Self {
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
    /// whose stop must not mark the authoritative evaluation as interrupted.
    pub fn without_control(&self) -> Self {
        Self {
            used: Arc::clone(&self.used),
            scale: self.scale,
            probe: ControlProbe::default(),
        }
    }

    /// The stop this budget's evaluation observed, if any.
    pub fn interruption(&self) -> Option<ScanStop> {
        self.probe.stopped()
    }

    /// Charge `bytes` of the caller's own work over this source (such as
    /// tokenizing its observations) to the shared allowance. Exhaustion is
    /// [`ProcessingError::Bounds`], and later charges fail too.
    pub fn charge(&self, bytes: usize) -> Result<(), ProcessingError> {
        RetentionBudget::with_work(self.used.clone(), self.scale).charge(bytes)
    }

    #[cfg(test)]
    pub(crate) fn with_used_bytes(bytes: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(bytes)),
            scale: SourceScale::FLOOR,
            probe: ControlProbe::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Distinguishes work exhaustion from independent compatibility retention
    /// failures which also use ProcessingError::Bounds.
    pub fn is_exhausted(&self) -> bool {
        self.used.load(Ordering::Relaxed) > SourceBounds::new(self.scale).work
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
}

impl RetentionBudget {
    pub(crate) fn new() -> Self {
        Self::with_work(Arc::default(), SourceScale::FLOOR)
    }

    pub(crate) fn with_work(work_bytes: Arc<AtomicUsize>, scale: SourceScale) -> Self {
        Self {
            items: 0,
            bytes: 0,
            work_bytes,
            bounds: SourceBounds::new(scale),
            tokenized: false,
            probe: ControlProbe::default(),
            charges: 0,
        }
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
        if self
            .work_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                total
                    .checked_add(bytes.max(1))
                    .filter(|bytes| *bytes <= self.bounds.work)
            })
            .is_err()
        {
            self.work_bytes
                .store(self.bounds.work.saturating_add(1), Ordering::Relaxed);
            return Err(ProcessingError::Bounds);
        }
        Ok(())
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
        if next_items > self.bounds.projection_items || next_bytes > self.bounds.compatibility_bytes
        {
            return Err(ProcessingError::Bounds);
        }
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
        }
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
    pub(crate) scale: SourceScale,
    pub(crate) client: ClientId,
    pub(crate) source_id: String,
    source_instance: Option<CorrelationId>,
    pub(crate) sessions: Vec<CanonicalSessionEvaluation>,
    completion: EvaluationCompletion,
    visibility_limits: BTreeSet<VisibilityLimit>,
    pub(crate) tokenized: bool,
    interruption: Option<ScanStop>,
}
impl CanonicalSourceEvaluation {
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
    pub fn completion(&self) -> EvaluationCompletion {
        self.completion
    }
    pub fn visibility_limits(&self) -> &BTreeSet<VisibilityLimit> {
        &self.visibility_limits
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

/// One evaluated session, its replay candidate counts and its limits.
type SessionOutcome = (
    CanonicalSessionEvaluation,
    BTreeMap<String, usize>,
    Vec<VisibilityLimit>,
);

fn evaluate_source_inner(
    input: CanonicalSourceInput<'_>,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
    detailed: Option<&super::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
    tokens: Option<super::tokenization::TokenizedObservations<'_>>,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    let bounds = SourceBounds::new(work.scale);
    if input.observations.len() > bounds.observations {
        return Err(ProcessingError::Bounds);
    }
    let adapter_type = match NativeSource::lookup(input.client, input.source_id) {
        Some(source) => source.adapter_type(),
        // A client's hook journal: host-fed, never discovered.
        #[cfg(feature = "hook-journal")]
        None if input.client.owns_hook_journal(input.source_id) => {
            ClientId::HOOK_JOURNAL_ADAPTER_TYPE
        }
        None => return Err(ProcessingError::InvalidSource),
    };
    if let Some(instance) = input.source_instance {
        RetentionBudget::validate_text(instance.value())?;
    }
    let mut seen = BTreeSet::new();
    let mut retained_bytes = 0usize;
    for observation in input.observations {
        retained_bytes = retained_bytes
            .checked_add(observation.retained_byte_len())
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
    let mut sessions = Vec::new();
    let tokens = tokens
        .map(|tokens| super::tokenization::SourceTokens::new(tokens, input.observations))
        .transpose()?;
    let mut budget = RetentionBudget::with_work(work.used.clone(), work.scale);
    budget.tokenized = tokens.is_some();
    budget.retain_text(input.source_id)?;
    if let Some(instance) = input.source_instance {
        budget.retain_text(instance.value())?;
    }
    // Evaluates one session as a unit; the caller keeps it only when scan
    // control did not stop during it.
    let evaluate_session = |observations: Vec<&CanonicalObservationV2>,
                            budget: &mut RetentionBudget|
     -> Result<SessionOutcome, ProcessingError> {
        let rule_result =
            evaluate_rule_v1_session_with_tokens(rules, &observations, budget, tokens.as_ref())
                .map_err(|error| error.processing_error())?;
        let (mut action_findings, candidate_counts) = detailed
            .map(|options| {
                super::actions::evaluate_with_tokens(
                    rules.action_export(),
                    &rules.action_rules,
                    &observations,
                    options,
                    budget,
                    tokens.as_ref(),
                )
            })
            .transpose()?
            .unwrap_or_default();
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
                evaluate_tool_process_chain_views(
                    rules,
                    &observations,
                    &config.context,
                    &ProcessChainSessionConfig {
                        suppression_window: config.suppression_window,
                        max_correlations_per_rule_entity: config.max_correlations_per_rule_entity,
                        max_correlation_risk_per_entity: config.max_correlation_risk_per_entity,
                    },
                    budget,
                    detailed.is_some(),
                )
            })
            .transpose()
            .map_err(|error| match error {
                DetectionError::InvalidBounds => ProcessingError::Bounds,
                _ => ProcessingError::Evaluation,
            })?;
        if let (Some(options), Some(processes)) = (detailed, processes.as_ref()) {
            action_findings.extend(super::actions::process_findings(
                processes.detailed_results(),
                &observations,
                options,
                budget,
            )?);
        }
        let session_limits = [
            (
                input.source_instance.is_none(),
                VisibilityLimit::UnverifiedSourceInstance,
            ),
            (
                observations[0].session_id().is_none(),
                VisibilityLimit::MissingSessionIdentity,
            ),
            (
                rule_result
                    .detectors()
                    .iter()
                    .any(|d| d.not_evaluated_count() != 0),
                VisibilityLimit::DetectorNotEvaluated,
            ),
            (
                process.is_some()
                    && observations.iter().any(|o| {
                        matches!(o.body(), ObservationBody::Tool(_))
                            && (o.occurred_at().is_none()
                                || o.capability_context()
                                    .map(|c| c.resolve(CapabilityId::ToolCall))
                                    != Some(CapabilityAvailability::Supported))
                    }),
                VisibilityLimit::ProcessCapabilityUnavailable,
            ),
        ];
        let session_limits = session_limits
            .into_iter()
            .filter_map(|(applies, limit)| applies.then_some(limit))
            .collect::<Vec<_>>();
        let session_completion = if session_limits.is_empty() {
            EvaluationCompletion::Complete
        } else {
            EvaluationCompletion::VisibilityLimited
        };
        let mut activity = CanonicalActivity::default();
        let mut tools = BTreeSet::new();
        for observation in &observations {
            *activity
                .observation_counts
                .entry(format!(
                    "{}.{}",
                    observation.kind().as_str(),
                    observation.stage().as_str()
                ))
                .or_default() += 1;
            if let ObservationBody::Tool(tool) = observation.body()
                && let Some(name) = tool.name()
            {
                RetentionBudget::validate_text(name)?;
                tools.insert(name);
            }
        }
        for name in tools {
            budget.retain_text(name)?;
            activity.tool_names.push(name.to_owned());
        }
        if let Some(session_id) = observations[0].session_id() {
            budget.retain_text(session_id.value())?;
        }
        let event_time = observations
            .iter()
            .filter_map(|o| o.occurred_at())
            .next_back()
            .map(|t| t.as_str());
        if let Some(value) = event_time {
            budget.retain_text(value)?;
        }
        let tool_name = observations.iter().find_map(|o| match o.body() {
            ObservationBody::Tool(tool) => tool.name(),
            _ => None,
        });
        if let Some(value) = tool_name {
            budget.retain_text(value)?;
        }
        let session = CanonicalSessionEvaluation {
            session_id: observations[0].session_id().cloned(),
            event_time: event_time.map(str::to_owned),
            tool_name: tool_name.map(str::to_owned),
            activity,
            rules: rule_result,
            processes,
            completion: session_completion,
            action_findings,
        };
        Ok((session, candidate_counts, session_limits))
    };
    let mut completion = EvaluationCompletion::Complete;
    let mut visibility_limits = BTreeSet::new();
    let mut replay_counts = BTreeMap::new();
    let mut interruption = None;
    // Control applies from here, so a stop never fails the source-wide charges above.
    budget.probe = work.probe.clone();
    for observations in group_sessions(input.observations, input.source_instance.is_some()) {
        if let Some(stop) = budget.probe.check() {
            interruption = Some(stop);
            break;
        }
        let evaluated = evaluate_session(observations, &mut budget);
        // Work interrupted inside the session may have failed or been absorbed
        // as unevaluated; either way the session is unfinished and discarded.
        if let Some(stop) = budget.probe.stopped() {
            interruption = Some(stop);
            break;
        }
        let (session, candidate_counts, session_limits) = evaluated?;
        for (identity, count) in candidate_counts {
            *replay_counts.entry(identity).or_insert(0usize) += count;
        }
        if !session_limits.is_empty() {
            completion = EvaluationCompletion::VisibilityLimited;
            visibility_limits.extend(session_limits);
        }
        sessions.push(session);
    }
    if let Some(stop) = interruption {
        completion = EvaluationCompletion::VisibilityLimited;
        visibility_limits.insert(stop.visibility_limit());
    }
    // These clones are safe because their byte capacity was consumed above.
    if detailed.is_some() {
        for finding in sessions.iter_mut().flat_map(|s| &mut s.action_findings) {
            // An unevaluated session could repeat any candidate, so no replay
            // identity of an interrupted source is proven unique.
            if interruption.is_some()
                || finding
                    .replay_identity()
                    .is_some_and(|identity| replay_counts.get(identity.as_str()) != Some(&1))
            {
                finding.clear_replay_identity();
            }
        }
    }
    Ok(CanonicalSourceEvaluation {
        work_bytes: budget.work_bytes.clone(),
        scale: work.scale,
        client: input.client,
        source_id: input.source_id.to_owned(),
        source_instance: input.source_instance.cloned(),
        sessions,
        completion,
        visibility_limits,
        tokenized: budget.tokenized,
        interruption,
    })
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
