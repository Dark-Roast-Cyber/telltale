//! Compiler for the compiled rule form.
//!
//! The `RuleV1*` and `rule_v1_*` names, detector version 1 and the `compat.v1.*`
//! selectors name the compiled form that Rule v2 documents compile to, not an
//! authoring format; Rule v1 documents no longer load. They stay so that
//! fingerprints, semantic identities and selectors never change.
//!
//! This compiler consumes the effective compiled-rule view.  It intentionally
//! does not parse YAML and does not carry the legacy allowlist or evaluator into
//! Detection v2.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;
use telltale_rules::{RuleV1CompatibilityExport, RuleV1CompatibilityRule, RuleV1ContentMatcher};
use telltale_schema::event::{Evidence, PrivacySanitizer, SanitizationContext, evidence_hash};
use telltale_schema::observation::{JsonValue, ObservationFamily, ObservationStage};
use telltale_schema::scoring::{RiskAccountingError, RiskContribution};

use super::classification::finding_kind_for_detection_class;
use super::matcher::{MAX_PATTERN_BYTES, MatchState};
use super::observation_match::{CompiledObservationMatchDetector, RuleContent};
use super::selector::SelectorPresence;
use super::types::{
    DetectorIdentity, DetectorKind, EvaluationStatus, FindingMetadata, NonEvaluationReason,
    Severity,
};

/// Why rule content could not be compiled. Carries no rule text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleCompileError {
    /// The rule is not valid.
    InvalidRule,
    /// The rule targets a field Telltale does not know.
    UnknownTarget,
    /// The rule's detection class has no native mapping.
    UnmappableDetectionClass,
    /// The rule's severity is not valid.
    InvalidSeverity,
    /// The rule's score is out of range.
    ScoreOutOfRange,
    /// The rule's metadata is not valid.
    InvalidMetadata,
    /// A closed native interpretation predicate did not compile.
    NativePredicate,
    /// The bundled rules, which decide where a native action profile
    /// applies, did not load.
    BundledRules,
}

impl RuleCompileError {
    /// The closed failure code.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRule => "invalid_rule",
            Self::UnknownTarget => "unknown_target",
            Self::UnmappableDetectionClass => "unmappable_detection_class",
            Self::InvalidSeverity => "invalid_severity",
            Self::ScoreOutOfRange => "score_out_of_range",
            Self::InvalidMetadata => "invalid_metadata",
            Self::NativePredicate => "native_predicate",
            Self::BundledRules => "bundled_rules_invalid",
        }
    }
}

impl fmt::Display for RuleCompileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for RuleCompileError {}

#[derive(Debug, Clone)]
pub struct RuleV1CompatibilityPlan {
    export: RuleV1CompatibilityExport,
    detectors: Vec<CompiledObservationMatchDetector>,
    pub(crate) action_rules: super::actions::ActionRules,
}

#[derive(Debug)]
pub(crate) enum RuleV1SessionError {
    Bounds,
    Accounting,
}

impl RuleV1SessionError {
    pub(crate) fn processing_error(&self) -> super::session::ProcessingError {
        match self {
            Self::Bounds => super::session::ProcessingError::Bounds,
            Self::Accounting => super::session::ProcessingError::Evaluation,
        }
    }
}

impl From<RiskAccountingError> for RuleV1SessionError {
    fn from(_: RiskAccountingError) -> Self {
        Self::Accounting
    }
}

impl RuleV1CompatibilityPlan {
    pub fn semantic_provenance(&self) -> super::SemanticProvenance {
        self.semantic_provenance_with_options(&super::DetailedEvaluationOptions::default())
    }
    pub fn action_modifier_semantics(
        &self,
        id: &str,
        options: &super::DetailedEvaluationOptions,
    ) -> Option<super::ActionModifierSemantics> {
        self.export
            .modifiers()
            .iter()
            .find(|modifier| modifier.id == id)
            .map(|modifier| {
                super::actions::modifier_semantics(modifier, &self.action_rules.bundled, options)
            })
    }
    pub fn semantic_provenance_with_options(
        &self,
        options: &super::DetailedEvaluationOptions,
    ) -> super::SemanticProvenance {
        super::actions::provenance(&self.export, &self.action_rules.bundled, options)
    }
    /// Semantic provenance of an evaluation over observations tokenized
    /// under `tokenization`: [`Self::semantic_provenance_with_options`] (or
    /// the default options) with the tokenization identity added.
    pub fn semantic_provenance_tokenized(
        &self,
        options: Option<&super::DetailedEvaluationOptions>,
        tokenization: &super::tokenization::CompiledTokenization,
    ) -> super::SemanticProvenance {
        super::actions::provenance_with(
            &self.export,
            &self.action_rules.bundled,
            options.unwrap_or(&super::DetailedEvaluationOptions::default()),
            Some(tokenization.identity()),
        )
    }
    pub(crate) fn action_export(&self) -> &RuleV1CompatibilityExport {
        &self.export
    }
    pub fn policy_name(&self) -> Option<&str> {
        self.export.policy_name()
    }
    pub fn detectors(&self) -> &[CompiledObservationMatchDetector] {
        &self.detectors
    }
}

/// Session-level Rule v1 compatibility outcome after applying deterministic
/// status precedence.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleV1DetectorOutcome {
    Match,
    Error,
    Indeterminate,
    NoMatch,
    #[default]
    NotApplicable,
}

impl RuleV1DetectorOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Error => "error",
            Self::Indeterminate => "indeterminate",
            Self::NoMatch => "no_match",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Bounded aggregate for one Rule v1 compatibility detector in one session.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct RuleV1DetectorSessionEvaluation {
    detector_id: String,
    outcome: RuleV1DetectorOutcome,
    evaluated_match_count: u64,
    evaluated_no_match_count: u64,
    not_evaluated_count: u64,
    not_applicable_count: u64,
    detector_error_count: u64,
    non_evaluation_reason_counts: BTreeMap<String, u64>,
    matched_selector_paths: Vec<String>,
    projection: Vec<RuleV1MatchEvidence>,
}

/// Bounded, already-redacted compatibility evidence; no source observation is
/// copied. Dropped with the session result after projection.
#[derive(Clone)]
pub(crate) struct RuleV1MatchEvidence {
    pub(crate) observation_id: String,
    pub(crate) occurrence: usize,
    pub(crate) occurred_at: Option<String>,
    pub(crate) evidence: Evidence,
}

impl PartialEq for RuleV1MatchEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.observation_id == other.observation_id
            && self.occurrence == other.occurrence
            && self.occurred_at == other.occurred_at
            && self.evidence.field == other.evidence.field
            && self.evidence.redacted_value == other.evidence.redacted_value
            && self.evidence.hash == other.evidence.hash
            && self.evidence.rule_id == other.evidence.rule_id
    }
}
impl Eq for RuleV1MatchEvidence {}

impl fmt::Debug for RuleV1MatchEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleV1MatchEvidence")
            .field("occurrence", &self.occurrence)
            .finish_non_exhaustive()
    }
}

impl RuleV1DetectorSessionEvaluation {
    pub fn detector_id(&self) -> &str {
        &self.detector_id
    }
    pub fn outcome(&self) -> RuleV1DetectorOutcome {
        self.outcome
    }
    pub fn evaluated_match_count(&self) -> u64 {
        self.evaluated_match_count
    }
    pub fn evaluated_no_match_count(&self) -> u64 {
        self.evaluated_no_match_count
    }
    pub fn not_evaluated_count(&self) -> u64 {
        self.not_evaluated_count
    }
    pub fn not_applicable_count(&self) -> u64 {
        self.not_applicable_count
    }
    pub fn detector_error_count(&self) -> u64 {
        self.detector_error_count
    }
    pub fn non_evaluation_reason_counts(&self) -> &BTreeMap<String, u64> {
        &self.non_evaluation_reason_counts
    }
    #[cfg(test)]
    pub(crate) fn matched_selector_paths(&self) -> &[String] {
        &self.matched_selector_paths
    }
}

/// Rule v1 metadata reconstructed from matched atomic rules and triggered
/// modifiers. This is compatibility metadata, not native Detection v2 output.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub(crate) struct RuleV1CompatibilityMetadata {
    categories: Vec<String>,
    detection_classes: Vec<String>,
    signal_types: Vec<String>,
    analytic_intents: Vec<String>,
    atlas_tags: Vec<String>,
    tags: Vec<String>,
}

impl RuleV1CompatibilityMetadata {
    pub(crate) fn categories(&self) -> &[String] {
        &self.categories
    }
    pub(crate) fn detection_classes(&self) -> &[String] {
        &self.detection_classes
    }
    pub(crate) fn signal_types(&self) -> &[String] {
        &self.signal_types
    }
    pub(crate) fn analytic_intents(&self) -> &[String] {
        &self.analytic_intents
    }
    pub(crate) fn atlas_tags(&self) -> &[String] {
        &self.atlas_tags
    }
    pub(crate) fn tags(&self) -> &[String] {
        &self.tags
    }
}

/// Complete Rule v1 compatibility semantics for one caller-defined canonical
/// session. Only bounded redacted evidence and occurrence references are retained.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct RuleV1SessionEvaluation {
    detectors: Vec<RuleV1DetectorSessionEvaluation>,
    triggered_modifier_ids: Vec<String>,
    effective_rule_ids: Vec<String>,
    compatibility_contributions: Vec<RiskContribution>,
    compatibility_score: u64,
    compatibility_metadata: RuleV1CompatibilityMetadata,
}

impl RuleV1SessionEvaluation {
    pub(crate) fn projection(&self) -> impl Iterator<Item = &RuleV1MatchEvidence> {
        self.detectors
            .iter()
            .flat_map(|detector| detector.projection.iter())
    }
    pub(crate) fn detectors(&self) -> &[RuleV1DetectorSessionEvaluation] {
        &self.detectors
    }
    pub(crate) fn triggered_modifier_ids(&self) -> &[String] {
        &self.triggered_modifier_ids
    }
    pub(crate) fn effective_rule_ids(&self) -> &[String] {
        &self.effective_rule_ids
    }
    pub(crate) fn compatibility_contributions(&self) -> &[RiskContribution] {
        &self.compatibility_contributions
    }
    pub(crate) fn compatibility_score(&self) -> u64 {
        self.compatibility_score
    }
    pub(crate) fn compatibility_metadata(&self) -> &RuleV1CompatibilityMetadata {
        &self.compatibility_metadata
    }
}

/// Compile every effective Rule v1 rule to an observation matcher.  A single
/// compatibility detector may apply to Message and Tool observations because
/// legacy targets span those two canonical families. Each compiled detector
/// still evaluates one observation at a time; session evaluation provides
/// bounded compatibility aggregation.
pub fn compile_rule_v1(
    rules: &RuleV1CompatibilityExport,
) -> Result<RuleV1CompatibilityPlan, RuleCompileError> {
    // Patterns are compiled once per plan, reusing those the rule set compiled.
    let mut regexes = rules.regex_cache();
    let bundled = super::actions::BundledProfiles::load(rules, &mut regexes)?;
    let native = super::actions::NativePredicates::compile(&mut regexes)?;
    let detectors = rules
        .rules()
        .iter()
        .map(|rule| compile_rule(rule, &bundled, &native, &mut regexes))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RuleV1CompatibilityPlan {
        action_rules: super::actions::compile(rules, bundled, native, &mut regexes)?,
        export: rules.clone(),
        detectors,
    })
}

pub(crate) fn evaluate_rule_v1_session_with_budget(
    plan: &RuleV1CompatibilityPlan,
    observations: &[&telltale_schema::observation::CanonicalObservationV2],
    budget: &mut super::session::RetentionBudget,
) -> Result<RuleV1SessionEvaluation, RuleV1SessionError> {
    evaluate_rule_v1_session_with_tokens(plan, observations, budget, None)
}

pub(crate) fn evaluate_rule_v1_session_with_tokens(
    plan: &RuleV1CompatibilityPlan,
    observations: &[&telltale_schema::observation::CanonicalObservationV2],
    budget: &mut super::session::RetentionBudget,
    tokens: Option<&super::tokenization::SourceTokens<'_>>,
) -> Result<RuleV1SessionEvaluation, RuleV1SessionError> {
    let mut detectors = Vec::with_capacity(plan.detectors.len());
    let mut evidence_material = BTreeMap::new();
    let mut matched_atomic_rule_ids = BTreeSet::new();
    // The observations each matched rule matched, for linked modifiers.
    let mut occurrences = BTreeMap::new();
    for detector in &plan.detectors {
        let mut matched = Vec::new();
        let aggregate = aggregate_detector_session(
            detector,
            observations,
            budget,
            &mut evidence_material,
            &mut matched,
            tokens,
        )?;
        if aggregate.outcome == RuleV1DetectorOutcome::Match {
            retain_text(budget, &aggregate.detector_id)?;
            matched_atomic_rule_ids.insert(aggregate.detector_id.clone());
            occurrences.insert(aggregate.detector_id.clone(), matched);
        }
        detectors.push(aggregate);
    }

    let selected = matched_atomic_rule_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    for rule in plan
        .export
        .rules()
        .iter()
        .filter(|rule| selected.contains(rule.id.as_str()) && rule.score > 0)
    {
        super::session::RetentionBudget::validate_text(&rule.explanation)
            .map_err(|_| RuleV1SessionError::Bounds)?;
    }
    // The linked download modifier needs the downloaded content to run, as it
    // does for action findings. A modifier with a declared link needs its steps
    // within that link; one without keeps co-occurrence anywhere in the session.
    let triggered = plan.export.triggered_modifiers(&selected);
    let steps = if triggered
        .iter()
        .any(|modifier| modifier.link.is_some() && !super::actions::linked_modifier(modifier))
    {
        super::modifier_link::session_steps(&plan.export, &occurrences, observations, budget)
            .map_err(|_| RuleV1SessionError::Bounds)?
    } else {
        super::modifier_link::Steps::new()
    };
    let mut withheld = BTreeSet::new();
    for modifier in triggered {
        let linked = if super::actions::linked_modifier(modifier) {
            super::actions::download_execution_linked(observations, budget)
        } else if let Some(link) = &modifier.link {
            super::modifier_link::linked_in_session(modifier, link, &steps)
        } else {
            Ok(true)
        }
        .map_err(|_| RuleV1SessionError::Bounds)?;
        if !linked {
            withheld.insert(modifier.id.as_str());
        }
    }
    for modifier in plan
        .export
        .triggered_modifiers_without(&selected, &withheld)
        .into_iter()
        .filter(|modifier| modifier.score > 0)
    {
        super::session::RetentionBudget::validate_text(&modifier.explanation)
            .map_err(|_| RuleV1SessionError::Bounds)?;
    }
    let content = plan.export.evaluate_matched_without(&selected, &withheld)?;
    let (
        triggered_modifier_ids,
        effective_rule_ids,
        compatibility_contributions,
        compatibility_score,
        compatibility_metadata,
    ) = if let Some(matches) = content {
        let triggered_modifier_ids = plan
            .export
            .modifiers()
            .iter()
            .filter(|modifier| matches.rule_ids.contains(&modifier.id))
            .map(|modifier| modifier.id.clone())
            .collect::<Vec<_>>();
        for rule_id in &triggered_modifier_ids {
            retain_text(budget, rule_id)?;
        }
        for contribution in &matches.contributions {
            retain_text(budget, contribution.id())?;
            retain_text(budget, contribution.rationale())?;
        }
        let metadata = RuleV1CompatibilityMetadata {
            categories: retain_values(budget, matches.categories)?,
            detection_classes: retain_values(budget, matches.detection_classes)?,
            signal_types: retain_values(budget, matches.signal_types)?,
            analytic_intents: retain_values(budget, matches.analytic_intents)?,
            atlas_tags: retain_values(budget, matches.atlas_tags)?,
            tags: retain_values(budget, matches.tags)?,
        };
        let ids = retain_values(budget, matches.rule_ids)?;
        (
            triggered_modifier_ids,
            ids,
            matches.contributions,
            matches.score,
            metadata,
        )
    } else {
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0,
            RuleV1CompatibilityMetadata::default(),
        )
    };
    let mut effective_rule_ids = effective_rule_ids;
    effective_rule_ids.sort();
    effective_rule_ids.dedup();
    let mut triggered_modifier_ids = triggered_modifier_ids;
    triggered_modifier_ids.sort();
    triggered_modifier_ids.dedup();

    Ok(RuleV1SessionEvaluation {
        detectors,
        triggered_modifier_ids,
        effective_rule_ids,
        compatibility_contributions,
        compatibility_score,
        compatibility_metadata,
    })
}

fn aggregate_detector_session(
    detector: &CompiledObservationMatchDetector,
    observations: &[&telltale_schema::observation::CanonicalObservationV2],
    budget: &mut super::session::RetentionBudget,
    evidence_material: &mut BTreeMap<(usize, String), (String, String)>,
    matched: &mut Vec<usize>,
    tokens: Option<&super::tokenization::SourceTokens<'_>>,
) -> Result<RuleV1DetectorSessionEvaluation, RuleV1SessionError> {
    retain_text(budget, detector.detector().id())?;
    let mut aggregate = RuleV1DetectorSessionEvaluation {
        detector_id: detector.detector().id().to_owned(),
        ..RuleV1DetectorSessionEvaluation::default()
    };
    for (occurrence, observation) in observations.iter().enumerate() {
        let typed = tokens.and_then(|t| t.session_matcher(detector.detector().id(), observation));
        let withheld = tokens.is_some_and(|t| t.message_withheld(observation));
        let result = detector
            .try_evaluate_with(observation, budget, typed, withheld)
            .map_err(|_| RuleV1SessionError::Bounds)?;
        if result.evaluation_status() == EvaluationStatus::EvaluatedMatch {
            budget.charge(1).map_err(|_| RuleV1SessionError::Bounds)?;
            matched.push(occurrence);
        }
        // Shell credit is score-once session context, not a per-action finding.
        // Retain its first matching observation only, but evaluate and count all
        // later observations so failures and other detectors remain visible.
        let retain_projection =
            detector.detector().id() != "execution.shell" || aggregate.evaluated_match_count == 0;
        if result.evaluation_status() == EvaluationStatus::EvaluatedMatch && retain_projection {
            for path in result.matched_selector_paths() {
                if aggregate.projection.len() >= budget.bounds.projection_items {
                    return Err(RuleV1SessionError::Bounds);
                }
                let selector =
                    super::SelectorId::parse(path).map_err(|_| RuleV1SessionError::Bounds)?;
                let field = path.strip_prefix("compat.v1.").unwrap_or(path);
                budget
                    .charge(path.len())
                    .map_err(|_| RuleV1SessionError::Bounds)?;
                let key = (occurrence, path.clone());
                let material = match evidence_material.entry(key) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let borrowed = if selector == super::SelectorId::CompatToolResult {
                            super::selector::borrow_tool_result_text(observation, budget)
                                .map_err(|_| RuleV1SessionError::Bounds)?
                        } else {
                            None
                        };
                        let resolution = if borrowed.is_some() {
                            None
                        } else {
                            Some(
                                super::SelectorRegistry::new()
                                    .try_resolve(selector, observation, budget)
                                    .map_err(|_| RuleV1SessionError::Bounds)?,
                            )
                        };
                        let value = if let Some((text, _)) = borrowed {
                            text
                        } else if let Some(JsonValue::String(value)) =
                            resolution.as_ref().and_then(|r| r.value())
                        {
                            value
                        } else {
                            continue;
                        };
                        // Event 3 detection evidence only (`event3::project_event3`).
                        // Sanitized and rendered for output; hashed below as evaluated.
                        let tokenized = budget.tokenized;
                        let redacted_value =
                            super::tokenization::sanitized(tokenized, value, &mut |text| {
                                PrivacySanitizer::try_sanitize_event3_evidence(
                                    SanitizationContext::Evidence,
                                    text,
                                    &mut |bytes| budget.charge(bytes),
                                )
                            })
                            .map_err(|_| RuleV1SessionError::Bounds)?;
                        super::session::RetentionBudget::validate_text(&redacted_value)
                            .map_err(|_| RuleV1SessionError::Bounds)?;
                        budget
                            .charge(value.len())
                            .map_err(|_| RuleV1SessionError::Bounds)?;
                        // Cache only bounded sanitized material, never raw text.
                        // Cache capacity and each rule's projection are charged
                        // independently before retention. It lives for one session.
                        budget
                            .consume(1, 8 + path.len() + redacted_value.len() + 64)
                            .map_err(|_| RuleV1SessionError::Bounds)?;
                        entry.insert((redacted_value, evidence_hash(value)))
                    }
                };
                let (redacted_value, hash) = &*material;
                let occurred_at = observation.occurred_at().map(|time| time.as_str());
                if let Some(time) = occurred_at {
                    super::session::RetentionBudget::validate_text(time)
                        .map_err(|_| RuleV1SessionError::Bounds)?;
                }
                let retained_bytes = observation
                    .observation_id()
                    .len()
                    .checked_add(field.len())
                    .and_then(|bytes| bytes.checked_add(redacted_value.len()))
                    .and_then(|bytes| bytes.checked_add(64))
                    .and_then(|bytes| bytes.checked_add(detector.detector().id().len()))
                    .and_then(|bytes| bytes.checked_add(occurred_at.map_or(0, str::len)))
                    .ok_or(RuleV1SessionError::Bounds)?;
                budget
                    .consume(1, retained_bytes)
                    .map_err(|_| RuleV1SessionError::Bounds)?;
                aggregate.projection.push(RuleV1MatchEvidence {
                    observation_id: observation.observation_id().to_owned(),
                    occurrence,
                    occurred_at: occurred_at.map(str::to_owned),
                    evidence: Evidence {
                        field: field.to_owned(),
                        redacted_value: redacted_value.clone(),
                        hash: Some(hash.clone()),
                        rule_id: Some(detector.detector().id().to_owned()),
                    },
                });
            }
        }
        add_detector_result(&mut aggregate, result);
    }
    aggregate.matched_selector_paths.sort();
    aggregate.matched_selector_paths.dedup();
    Ok(aggregate)
}

fn add_detector_result(
    aggregate: &mut RuleV1DetectorSessionEvaluation,
    result: super::types::DetectorResult,
) {
    match result.evaluation_status() {
        EvaluationStatus::EvaluatedMatch => {
            aggregate.evaluated_match_count += 1;
            aggregate.outcome = max_outcome(aggregate.outcome, RuleV1DetectorOutcome::Match);
            for path in result.matched_selector_paths() {
                if !aggregate.matched_selector_paths.contains(path) {
                    aggregate.matched_selector_paths.push(path.clone());
                }
            }
        }
        EvaluationStatus::EvaluatedNoMatch => {
            aggregate.evaluated_no_match_count += 1;
            aggregate.outcome = max_outcome(aggregate.outcome, RuleV1DetectorOutcome::NoMatch);
        }
        EvaluationStatus::NotEvaluated => {
            aggregate.not_evaluated_count += 1;
            aggregate.outcome =
                max_outcome(aggregate.outcome, RuleV1DetectorOutcome::Indeterminate);
            if let Some(reason) = result.non_evaluation_reason() {
                *aggregate
                    .non_evaluation_reason_counts
                    .entry(reason.as_str().to_owned())
                    .or_default() += 1;
            }
        }
        EvaluationStatus::NotApplicable => aggregate.not_applicable_count += 1,
        EvaluationStatus::DetectorError => {
            aggregate.detector_error_count += 1;
            aggregate.outcome = max_outcome(aggregate.outcome, RuleV1DetectorOutcome::Error);
        }
    }
}

fn max_outcome(left: RuleV1DetectorOutcome, right: RuleV1DetectorOutcome) -> RuleV1DetectorOutcome {
    if outcome_rank(right) > outcome_rank(left) {
        right
    } else {
        left
    }
}

fn outcome_rank(outcome: RuleV1DetectorOutcome) -> u8 {
    match outcome {
        RuleV1DetectorOutcome::NotApplicable => 0,
        RuleV1DetectorOutcome::NoMatch => 1,
        RuleV1DetectorOutcome::Indeterminate => 2,
        RuleV1DetectorOutcome::Error => 3,
        RuleV1DetectorOutcome::Match => 4,
    }
}

fn retain_values(
    budget: &mut super::session::RetentionBudget,
    values: Vec<String>,
) -> Result<Vec<String>, RuleV1SessionError> {
    for value in &values {
        retain_text(budget, value)?;
    }
    Ok(values)
}

fn retain_text(
    budget: &mut super::session::RetentionBudget,
    value: &str,
) -> Result<(), RuleV1SessionError> {
    budget
        .retain_text(value)
        .map_err(|_| RuleV1SessionError::Bounds)
}

pub(crate) fn rule_metadata(
    rule: &RuleV1CompatibilityRule,
) -> Result<FindingMetadata, RuleCompileError> {
    if rule.signal_type != "atomic" {
        return Err(RuleCompileError::InvalidMetadata);
    }
    let finding_kind = finding_kind_for_detection_class(&rule.detection_class)
        .map_err(|_| RuleCompileError::UnmappableDetectionClass)?;
    let severity = severity(&rule.severity)?;
    if rule.score > 100 {
        return Err(RuleCompileError::ScoreOutOfRange);
    }
    let tags = rule.tags.iter().map(String::as_str).collect::<Vec<_>>();
    let techniques = rule
        .atlas_tags
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let metadata = FindingMetadata::new(finding_kind, &rule.category, severity)
        .map_err(|_| RuleCompileError::InvalidMetadata)?
        .with_risk_points(rule.score)
        .map_err(|_| RuleCompileError::ScoreOutOfRange)?
        .with_tags(tags)
        .map_err(|_| RuleCompileError::InvalidMetadata)?
        .with_techniques(techniques)
        .map_err(|_| RuleCompileError::InvalidMetadata)?;
    Ok(metadata)
}

/// The most matchers one rule compiles with: the bound the former matcher tree
/// put on its branches. The loader allows one matcher per field, far fewer.
const MAX_RULE_MATCHERS: usize = 64;

fn compile_rule(
    rule: &RuleV1CompatibilityRule,
    bundled: &super::actions::BundledProfiles,
    native: &super::actions::NativePredicates,
    regexes: &mut telltale_rules::RegexCache,
) -> Result<CompiledObservationMatchDetector, RuleCompileError> {
    let metadata = rule_metadata(rule)?;

    if rule.matchers.is_empty() {
        return Err(RuleCompileError::InvalidRule);
    }
    for matcher in &rule.matchers {
        if matcher.regex.len() > MAX_PATTERN_BYTES
            || matcher
                .exclusion_regex
                .as_ref()
                .is_some_and(|regex| regex.len() > MAX_PATTERN_BYTES)
        {
            return Err(RuleCompileError::InvalidMetadata);
        }
    }
    let content = rule
        .compile_content_matcher(regexes)
        .map_err(|_| RuleCompileError::InvalidMetadata)?;
    let mut targets = Vec::new();
    let mut families = Vec::new();
    let mut required_capabilities = BTreeSet::new();
    for matcher in &rule.matchers {
        let selector = compat_selector(&matcher.target)?;
        required_capabilities.extend(selector.required_capability());
        targets.push(matcher.target.clone());
        for family in selector_families(&matcher.target) {
            if !families.contains(&family) {
                families.push(family);
            }
        }
    }
    if rule.matchers.len() > MAX_RULE_MATCHERS {
        return Err(RuleCompileError::InvalidMetadata);
    }
    let identity = DetectorIdentity::new(DetectorKind::ObservationMatch, &rule.id)
        .map_err(|_| RuleCompileError::InvalidMetadata)?
        .with_version("1")
        .map_err(|_| RuleCompileError::InvalidMetadata)?
        .with_rule_version(1)
        .map_err(|_| RuleCompileError::InvalidMetadata)?;
    let stages = families
        .iter()
        .flat_map(|family| family_stages(*family).iter().copied())
        .collect::<Vec<_>>();
    CompiledObservationMatchDetector::new(
        identity,
        families,
        stages,
        required_capabilities,
        metadata,
        RuleContent {
            matcher: content,
            targets,
            reading: super::actions::session_reading(rule, bundled, native),
        },
    )
    .map_err(|_| RuleCompileError::InvalidMetadata)
}

/// The canonical adapter resolves only truthful compatibility selectors. Rule
/// predicates (including exclusions) run in the I/O-free Rule v1 content owner.
pub(super) fn evaluate_content_matcher(
    matcher: &RuleV1ContentMatcher,
    targets: &[String],
    reading: &super::actions::SessionReading,
    observation: &telltale_schema::observation::CanonicalObservationV2,
    budget: &mut super::session::RetentionBudget,
    message_withheld: bool,
) -> Result<(MatchState, Vec<String>), super::session::ProcessingError> {
    // A field the bundled rule's field guard does not read is neither resolved
    // nor charged: it is neither a match nor unknown.
    let targets = targets
        .iter()
        .filter(|target| {
            reading
                .field
                .is_none_or(|read| read(target.as_str(), observation))
        })
        .collect::<Vec<_>>();
    // A message whose content tokenization withheld shows its text to no rule
    // that reads message text here; other targets read as they always do.
    if message_withheld
        && targets
            .iter()
            .any(|target| selector_families(target) == [ObservationFamily::Message])
    {
        return Ok((
            MatchState::NotEvaluated(NonEvaluationReason::InsufficientVisibility),
            Vec::new(),
        ));
    }
    let registry = super::SelectorRegistry::new();
    // Each target is read once: a tool result's text borrowed whole, or a
    // registry resolution.
    enum Read<'a> {
        Borrowed(&'a str, SelectorPresence),
        Resolved(super::selector::SelectorResolution),
    }
    let mut reads = Vec::with_capacity(targets.len());
    let mut unknown = Vec::new();
    for target in &targets {
        let selector = super::SelectorId::parse(&format!("compat.v1.{target}"))
            .map_err(|_| super::session::ProcessingError::Evaluation)?;
        let borrowed = if selector == super::SelectorId::CompatToolResult {
            super::selector::borrow_tool_result_text(observation, budget)?
        } else {
            None
        };
        reads.push(match borrowed {
            Some((text, presence)) => Read::Borrowed(text, presence),
            None => Read::Resolved(registry.try_resolve(selector, observation, budget)?),
        });
    }
    let mut fields = Vec::new();
    for (target, read) in targets.iter().zip(&reads) {
        let presence = match read {
            Read::Borrowed(_, presence) => *presence,
            Read::Resolved(resolution) => resolution.presence(),
        };
        match presence {
            SelectorPresence::UnavailableVisibility => {
                unknown.push(NonEvaluationReason::InsufficientVisibility)
            }
            SelectorPresence::MetadataMissing => unknown.push(NonEvaluationReason::IneligibleInput),
            SelectorPresence::Present => match read {
                Read::Borrowed(text, _) => fields.push((target.as_str(), *text)),
                Read::Resolved(resolution) => {
                    match resolution.value() {
                        Some(JsonValue::String(value)) => {
                            fields.push((target.as_str(), value.as_str()))
                        }
                        _ => unknown.push(NonEvaluationReason::TypeMismatch),
                    }
                    // A partial field's match counts as before; its no-match does not.
                    if resolution.is_partial() {
                        unknown.push(NonEvaluationReason::InsufficientVisibility);
                    }
                }
            },
            SelectorPresence::Absent => {}
        }
    }
    let mut paths = matcher
        .try_matching_fields(&fields, &mut |bytes| budget.charge(bytes))?
        .iter()
        .map(|(name, _)| format!("compat.v1.{name}"))
        .collect::<Vec<_>>();
    // Beside its own patterns, a bundled rule with a command reading takes the
    // action view's reading (object-storage and GitHub CLI uploads, a Python
    // one-liner's fetch that runs), which selects each command field: what an
    // action reads, a session event does.
    let transfer_fields = fields
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| matches!(*name, "command" | "arguments"))
        .map(|name| format!("compat.v1.{name}"))
        .filter(|path| !paths.contains(path))
        .collect::<Vec<_>>();
    if let Some(read) = &reading.command
        && !transfer_fields.is_empty()
        && read.read(observation, budget)?
    {
        paths.extend(transfer_fields);
    }
    paths.sort();
    paths.dedup();
    if !paths.is_empty() {
        Ok((MatchState::Match, paths))
    } else if let Some(reason) = unknown.into_iter().min() {
        Ok((MatchState::NotEvaluated(reason), Vec::new()))
    } else {
        Ok((MatchState::NoMatch, Vec::new()))
    }
}

fn compat_selector(target: &str) -> Result<super::SelectorId, RuleCompileError> {
    match super::SelectorId::parse(&format!("compat.v1.{target}")) {
        Ok(id) if id.backing() == super::SelectorBacking::Compatibility => Ok(id),
        _ => Err(RuleCompileError::UnknownTarget),
    }
}

fn selector_families(target: &str) -> [ObservationFamily; 1] {
    match target {
        "assistant_context" | "user_context" => [ObservationFamily::Message],
        _ => [ObservationFamily::Tool],
    }
}

fn family_stages(family: ObservationFamily) -> &'static [ObservationStage] {
    const MESSAGE: &[ObservationStage] = &[ObservationStage::MessageObserved];
    const TOOL: &[ObservationStage] = &[
        ObservationStage::ToolProposed,
        ObservationStage::ToolRequested,
        ObservationStage::ToolExecutionStarted,
        ObservationStage::ToolExecutionCompleted,
        ObservationStage::ToolResultReturned,
    ];
    match family {
        ObservationFamily::Message => MESSAGE,
        ObservationFamily::Tool => TOOL,
        _ => &[],
    }
}

fn severity(value: &str) -> Result<Severity, RuleCompileError> {
    Severity::parse(value).ok_or(RuleCompileError::InvalidSeverity)
}

#[cfg(test)]
mod tests;
