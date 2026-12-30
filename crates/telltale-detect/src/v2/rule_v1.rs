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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};
use telltale_rules::{
    RuleV1CompatibilityExport, RuleV1CompatibilityModifier, RuleV1CompatibilityRule,
    RuleV1ContentMatcher,
};
use telltale_schema::event::{Evidence, PrivacySanitizer, SanitizationContext, evidence_hash};
use telltale_schema::observation::{
    CanonicalObservationV2, IdentityBasis, IdentityCoordinateValue, JsonValue, ObservationBody,
    ObservationFamily, ObservationStage,
};
use telltale_schema::scoring::{RiskAccountingError, RiskContribution};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::classification::finding_kind_for_detection_class;
use super::matcher::{MAX_PATTERN_BYTES, MatchState};
use super::observation_match::{CompiledObservationMatchDetector, ObservationOutcome, RuleContent};
use super::retention::{self, Group, Level, Link, Weight};
use super::selector::SelectorPresence;
use super::session::{Account, RetentionBudget};
use super::tool_arguments;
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
    scoring: super::SessionScoring,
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
    /// The plan with session events scored by `scoring`.
    #[must_use]
    pub fn with_session_scoring(mut self, scoring: super::SessionScoring) -> Self {
        self.scoring = scoring;
        self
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
    /// Every match evidence is shown for, held in `projection` or not.
    group: Group,
    /// The fields those matches name, one evidence item each.
    evidence_count: usize,
    /// Later matches whose evidence was not built, after the source passed a
    /// bound; [`RuleV1SessionEvaluation::retain`] builds what it selects.
    unheld: Vec<Unheld>,
    /// [`evidence_digest`] over every match, shown or not.
    digest: String,
    /// The last [`MAX_MATCH_IDS`] of those matches.
    match_ids: VecDeque<MatchId>,
}

/// Matches of one rule in one session that are identified one by one.
const MAX_MATCH_IDS: usize = 1_024;

/// Identifies one match behind a detection: its rule, what its fields hold, its
/// observation and its time. The same text in another observation is another
/// match, and so is another text in the same one. A source may give an
/// observation the ID or the position of an earlier one after its file was
/// rewritten: the time tells them apart, however it is written. The text counts as
/// it was evaluated, before redaction, so a change of redaction alone changes no
/// identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MatchId {
    /// The place of its observation in the session.
    pub(crate) occurrence: usize,
    /// `None` without a time.
    pub(crate) hash: Option<[u8; 16]>,
    /// The place of the call's request, where this is a later record of the same call
    /// and the rule matched the same text of the request there; see
    /// [`RequestMatches`].
    pub(crate) request: Option<usize>,
}

/// The requests a rule matched, to tell a later record of the same call that says
/// no more. A store that writes a call in one place shows the request alone while
/// the call runs, and with its result once it has ended. What the rule matched in
/// the request is then no news.
///
/// It is the same call only by its message, its place there, its ID and its tool,
/// and the same match only if the rule matched the same fields with the same
/// text, each of them a field of the request. A session file that grows needs none
/// of this: all that a record says comes at once.
#[derive(Default)]
struct RequestMatches(BTreeMap<ShortHash, (ShortHash, usize)>);

impl RequestMatches {
    /// The place of the request that a match with a time repeats. `text` identifies
    /// its fields and their text.
    fn repeated(
        &mut self,
        observation: &CanonicalObservationV2,
        matched: Unheld,
        text: ShortHash,
    ) -> Option<usize> {
        let of_request = |selector| {
            !matches!(
                selector,
                super::SelectorId::CompatToolResult
                    | super::SelectorId::CompatAssistantContext
                    | super::SelectorId::CompatUserContext
            )
        };
        if !matched.selectors().all(of_request) {
            return None;
        }
        let call = native_call(observation)?;
        if observation.stage() != ObservationStage::ToolRequested {
            let (request, occurrence) = self.0.get(&call)?;
            return (*request == text).then_some(*occurrence);
        }
        if self.0.len() < MAX_MATCH_IDS {
            self.0.insert(call, (text, matched.occurrence));
        }
        None
    }
}

/// Identifies a call by its native record, its place in it, its ID and its tool.
fn native_call(observation: &CanonicalObservationV2) -> Option<ShortHash> {
    let ObservationBody::Tool(tool) = observation.body() else {
        return None;
    };
    let IdentityBasis::StableSourceCoordinate {
        domain,
        coordinate_value: IdentityCoordinateValue::NativeId(record),
        child_ordinal,
        ..
    } = observation.identity_basis()
    else {
        return None;
    };
    observation.session_id()?;
    let call = observation.correlation().call_id()?;
    let mut id = match_id(domain);
    for part in [record.as_str(), call.value(), tool.name()?] {
        add_part(&mut id, part.as_bytes());
    }
    id.update(child_ordinal.to_le_bytes());
    Some(short(id))
}

/// Every link of the modifiers a session triggers. A link can join matches that
/// are each known, and rest on a command that no rule but [`SHELL_RULE`] matched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LinkIds {
    /// The places of a link's observations, and a hash of its modifier and of
    /// their IDs, times and commands.
    pub(crate) links: Vec<(Vec<usize>, [u8; 16])>,
    /// Whether these are all, and no modifier applies without a link.
    pub(crate) all: bool,
}

impl Default for LinkIds {
    fn default() -> Self {
        Self {
            links: Vec::new(),
            all: true,
        }
    }
}

/// A match without its evidence: its observation, and the compatibility
/// selectors it matched as their bits in [`COMPAT_PATHS`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Unheld {
    occurrence: usize,
    paths: u16,
}

/// The selectors a compiled rule can name in a match, in path order.
const COMPAT_PATHS: [super::SelectorId; 10] = {
    use super::SelectorId as Id;
    [
        Id::CompatArguments,
        Id::CompatAssistantContext,
        Id::CompatCommand,
        Id::CompatFilePath,
        Id::CompatToolKind,
        Id::CompatToolName,
        Id::CompatToolResult,
        Id::CompatUrl,
        Id::CompatUserContext,
        Id::CompatWrittenPath,
    ]
};

impl Unheld {
    fn new(occurrence: usize, paths: &[String]) -> Result<Self, RuleV1SessionError> {
        let mut bits = 0;
        for path in paths {
            let bit = COMPAT_PATHS
                .iter()
                .position(|selector| selector.as_str() == path)
                .ok_or(RuleV1SessionError::Bounds)?;
            bits |= 1 << bit;
        }
        Ok(Self {
            occurrence,
            paths: bits,
        })
    }

    /// A match in the observation at `occurrence` of the selectors in `paths`.
    pub(super) fn at(occurrence: usize, paths: u16) -> Self {
        Self { occurrence, paths }
    }

    pub(super) fn occurrence(self) -> usize {
        self.occurrence
    }

    /// The bit of a selector a compiled rule can name.
    pub(super) fn field(selector: super::SelectorId) -> u8 {
        let mut fields = COMPAT_PATHS.iter();
        fields.position(|own| *own == selector).unwrap_or_default() as u8
    }

    pub(super) fn selectors(self) -> impl Iterator<Item = super::SelectorId> {
        COMPAT_PATHS
            .into_iter()
            .enumerate()
            .filter(move |(bit, _)| self.paths & (1 << bit) != 0)
            .map(|(_, selector)| selector)
    }
}

/// A session as the links and the evidence of its rules read it.
pub(crate) trait ReadSession {
    /// How many observations it has.
    fn length(&self) -> usize;

    /// The tool-call position of each observation.
    fn call_positions(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<usize>, super::session::ProcessingError>;

    /// When the observation at `occurrence` was made, if it says so.
    fn time(
        &self,
        occurrence: usize,
        budget: &mut RetentionBudget,
    ) -> Result<Option<OffsetDateTime>, super::session::ProcessingError>;

    /// See [`super::actions::download_runs`].
    fn download_runs(
        &self,
        most: usize,
        uses_up: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Vec<usize>>, super::session::ProcessingError>;

    /// See [`super::related::batches`].
    fn call_batches(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(usize, usize)>, super::session::ProcessingError>;

    /// The ID of the observation at `occurrence`, and [`step_text`] of it. Asked
    /// only of the steps of a link.
    fn step(
        &self,
        occurrence: usize,
        budget: &mut RetentionBudget,
    ) -> Result<(String, ShortHash), super::session::ProcessingError>;

    /// The evidence of the match at this occurrence and place; see [`evidence_of`].
    fn evidence(
        &self,
        rule_id: &str,
        at: (usize, usize),
        matched: Unheld,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<RuleV1MatchEvidence>, super::session::ProcessingError>;
}

/// A session whose observations are all held, in session order.
#[derive(Clone, Copy)]
pub(crate) struct HeldObservations<'s>(pub(crate) &'s [&'s CanonicalObservationV2]);

impl ReadSession for HeldObservations<'_> {
    fn length(&self) -> usize {
        self.0.len()
    }

    fn call_positions(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<usize>, super::session::ProcessingError> {
        super::modifier_link::call_positions(self.0, budget)
    }

    fn time(
        &self,
        occurrence: usize,
        budget: &mut RetentionBudget,
    ) -> Result<Option<OffsetDateTime>, super::session::ProcessingError> {
        let observation = self
            .0
            .get(occurrence)
            .ok_or(super::session::ProcessingError::Bounds)?;
        let Some(time) = observation.occurred_at() else {
            return Ok(None);
        };
        budget.charge(time.as_str().len())?;
        Ok(OffsetDateTime::parse(time.as_str(), &Rfc3339).ok())
    }

    fn download_runs(
        &self,
        most: usize,
        uses_up: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Vec<usize>>, super::session::ProcessingError> {
        super::actions::download_runs(self.0, most, uses_up, budget)
    }

    fn call_batches(
        &self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(usize, usize)>, super::session::ProcessingError> {
        super::related::observed_batches(self.0, budget)
    }

    fn step(
        &self,
        occurrence: usize,
        budget: &mut RetentionBudget,
    ) -> Result<(String, ShortHash), super::session::ProcessingError> {
        let observation = self.0[occurrence];
        let text = step_text(observation, budget)?;
        Ok((observation.observation_id().to_owned(), text))
    }

    fn evidence(
        &self,
        rule_id: &str,
        at: (usize, usize),
        matched: Unheld,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<RuleV1MatchEvidence>, super::session::ProcessingError> {
        let observation = self.0[at.0];
        evidence_of(
            rule_id,
            observation,
            at,
            matched,
            budget,
            &mut Material::default(),
        )
    }
}

/// Bounded, already-redacted compatibility evidence; no source observation is
/// copied. Dropped with the session result after projection.
#[derive(Clone)]
pub(crate) struct RuleV1MatchEvidence {
    pub(crate) observation_id: String,
    pub(crate) occurrence: usize,
    /// The match's place among its rule's matches in the session.
    pub(crate) place: usize,
    pub(crate) occurred_at: Option<String>,
    /// As if it is shown: what fits an event is counted with it.
    pub(crate) evidence: Evidence,
    /// Whether an event shows a marker for its text.
    pub(crate) is_withheld: bool,
}

impl PartialEq for RuleV1MatchEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.observation_id == other.observation_id
            && self.occurrence == other.occurrence
            && self.place == other.place
            && self.occurred_at == other.occurred_at
            && self.evidence.field == other.evidence.field
            && self.evidence.redacted_value == other.evidence.redacted_value
            && self.evidence.hash == other.evidence.hash
            && self.evidence.rule_id == other.evidence.rule_id
            && self.is_withheld == other.is_withheld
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
    pub(crate) fn group(&self) -> &Group {
        &self.group
    }
    pub(crate) fn evidence(&self) -> &[RuleV1MatchEvidence] {
        &self.projection
    }
    /// Evidence items of matches whose evidence was not retained.
    pub(crate) fn omitted_evidence(&self) -> usize {
        self.evidence_count - self.projection.len()
    }

    /// The last matches behind this rule's evidence, retained or not.
    pub(crate) fn match_ids(&self) -> impl ExactSizeIterator<Item = MatchId> + '_ {
        self.match_ids.iter().copied()
    }

    /// Identifies every match behind this rule's evidence, retained or not.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    /// Keeps the evidence of the matches at `level` and no other, building what
    /// was not built.
    fn retain(
        &mut self,
        level: Level,
        session: &impl ReadSession,
        left: &mut usize,
        budget: &mut RetentionBudget,
    ) -> Result<(), super::session::ProcessingError> {
        if self.unheld.is_empty() && self.group.keeps_all(level) {
            return Ok(());
        }
        let group = &self.group;
        self.projection
            .retain(|item| group.keeps(level, item.place));
        let first = self.group.matches - self.unheld.len();
        for (place, unheld) in (first..).zip(std::mem::take(&mut self.unheld)) {
            if !self.group.keeps(level, place) {
                continue;
            }
            // Half of what is left, as actions need the rest.
            let shown = budget.reporting(1, 2 * (*left).max(1), |budget| {
                let at = (unheld.occurrence, place);
                session.evidence(&self.detector_id, at, unheld, budget)
            })?;
            *left = left.saturating_sub(1);
            self.projection.extend(shown.unwrap_or_default());
        }
        Ok(())
    }
}

impl RuleV1MatchEvidence {
    fn retained(
        rule_id: &str,
        (observation_id, occurred_at): (&str, Option<&str>),
        (occurrence, place): (usize, usize),
        field: &str,
        shown: &FieldEvidence,
        budget: &mut RetentionBudget,
    ) -> Result<Self, super::session::ProcessingError> {
        if let Some(time) = occurred_at {
            RetentionBudget::validate_text(time)?;
        }
        budget.consume(
            1,
            observation_id.len()
                + field.len()
                + shown.text.len()
                + 64
                + rule_id.len()
                + occurred_at.map_or(0, str::len),
        )?;
        Ok(Self {
            observation_id: observation_id.to_owned(),
            occurrence,
            place,
            occurred_at: occurred_at.map(str::to_owned),
            evidence: Evidence {
                field: field.to_owned(),
                redacted_value: shown.text.clone(),
                hash: Some(shown.hash.clone()),
                rule_id: Some(rule_id.to_owned()),
            },
            is_withheld: shown.is_withheld,
        })
    }
}

/// Adds one evidence item to a rule's digest: what identifies its value and
/// its observation, not how the value is shown.
fn evidence_digest(digest: &mut Sha256, field: &str, hash: &str, observation_id: &str) {
    for value in [field, hash, observation_id] {
        digest.update((value.len() as u64).to_le_bytes());
        digest.update(value.as_bytes());
    }
}

pub(super) fn evidence_field(selector: super::SelectorId) -> &'static str {
    let path = selector.as_str();
    path.strip_prefix("compat.v1.").unwrap_or(path)
}

/// Reads the text a match of `selector` in this observation is about.
pub(super) fn read_evidence<T>(
    selector: super::SelectorId,
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
    read: impl FnOnce(&str, &mut RetentionBudget) -> Result<T, super::session::ProcessingError>,
) -> Result<Option<T>, super::session::ProcessingError> {
    if selector == super::SelectorId::CompatToolResult
        && let Some((text, _)) = super::selector::borrow_tool_result_text(observation, budget)?
    {
        return read(text, budget).map(Some);
    }
    let resolution = super::SelectorRegistry::new().try_resolve(selector, observation, budget)?;
    match resolution.value() {
        Some(JsonValue::String(value)) => read(value, budget).map(Some),
        // A rule matched one of the commands. Which one is not kept, so all are shown.
        _ if selector == super::SelectorId::CompatCommand => {
            let commands = wrapped_commands(observation).collect::<Vec<_>>();
            if commands.is_empty() {
                return Ok(None);
            }
            budget.charge(commands.iter().map(|command| command.len() + 1).sum())?;
            read(&commands.join("\n"), budget).map(Some)
        }
        // What no field holds, a rule that matched it took from the arguments.
        _ if selector == super::SelectorId::CompatFilePath => {
            let mut paths = given_paths(observation, budget)?;
            if paths
                .iter()
                .any(|path| tool_arguments::names_credentials(path))
            {
                paths.retain(|path| tool_arguments::names_credentials(path));
            }
            if paths.is_empty() {
                return Ok(None);
            }
            read(&paths.join("\n"), budget).map(Some)
        }
        _ => Ok(None),
    }
}

/// What evidence says of the text a match is about.
#[derive(Clone)]
pub(super) struct FieldEvidence {
    /// It sanitized. Held, counted and charged for as any other also where it
    /// [`Self::is_withheld`], so that nothing else that is reported depends on that.
    pub(super) text: String,
    pub(super) hash: String,
    /// Whether an event may not show it.
    pub(super) is_withheld: bool,
}

/// The sanitized text and the hash of what a match is about, for Event 3
/// detection evidence only (`event3::project_event3`): sanitized and rendered
/// for output, hashed as evaluated.
pub(super) fn evidence_material(
    selector: super::SelectorId,
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
) -> Result<Option<FieldEvidence>, super::session::ProcessingError> {
    read_evidence(selector, observation, budget, |value, budget| {
        let tokenized = budget.tokenized;
        let redacted_value = super::tokenization::sanitized(tokenized, value, &mut |text| {
            PrivacySanitizer::try_sanitize_event3_evidence(
                SanitizationContext::Evidence,
                text,
                &mut |bytes| budget.charge(bytes),
            )
        })?;
        RetentionBudget::validate_text(&redacted_value)?;
        budget.charge(value.len())?;
        let (hash, is_withheld) = match_hash(selector, observation, value);
        Ok(FieldEvidence {
            text: redacted_value,
            hash,
            is_withheld,
        })
    })
}

/// The hash by which digests and IDs know the `value` a match is about, and whether that
/// is withheld. Anyone can try guesses of a text on its hash, so all that are withheld
/// have one hash, of bytes that are no text and so of none that is shown. The
/// observation still tells such matches apart.
fn match_hash(
    selector: super::SelectorId,
    observation: &CanonicalObservationV2,
    value: &str,
) -> (String, bool) {
    let is_withheld = selector.reads_result()
        && matches!(observation.body(), ObservationBody::Tool(tool) if tool.withholds_result());
    let hash = match is_withheld {
        true => hex::encode(Sha256::digest(b"telltale:withheld-result:v1\xff")),
        false => evidence_hash(value),
    };
    (hash, is_withheld)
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
    /// The observations some rule did not read, or whose links were not read,
    /// because the source ran out of work.
    unevaluated: Vec<usize>,
    chains: LinkedChains,
    link_ids: LinkIds,
}

impl RuleV1SessionEvaluation {
    /// The steps of linked chains that an event at `level`, or at any, shows
    /// beside the matches of its rules.
    pub(crate) fn run_steps(
        &self,
        level: Option<Level>,
    ) -> impl Iterator<Item = &RuleV1MatchEvidence> {
        let steps = self.chains.steps.iter();
        steps
            .filter(move |(shown, _)| level.is_none_or(|level| *shown <= level))
            .map(|(_, item)| item)
    }

    /// Finds the later links of the session's chains, for a source that shows
    /// less and so has to choose among them.
    pub(crate) fn find_links(
        &mut self,
        plan: &RuleV1CompatibilityPlan,
        session: &impl ReadSession,
        budget: &mut RetentionBudget,
    ) -> Result<(), super::session::ProcessingError> {
        let mut linked = Vec::new();
        for modifier in plan.export.modifiers() {
            if self.chains.modifiers.contains(&modifier.id) {
                let occurrences = &self.chains.occurrences;
                let most = usize::MAX;
                let links = linked_steps(plan, modifier, occurrences, session, most, true, budget)?;
                linked.push((modifier, links));
            }
        }
        if linked.is_empty() {
            return Ok(());
        }
        self.chains.places = chain_places(plan, &self.chains.occurrences, &linked);
        mark_chain(
            &mut self.detectors,
            plan,
            &self.chains.occurrences,
            &mut self.chains.places,
        );
        Ok(())
    }

    pub(crate) fn link_ids(&self) -> &LinkIds {
        &self.link_ids
    }

    pub(crate) fn unevaluated(&self) -> &[usize] {
        &self.unevaluated
    }

    #[cfg(test)]
    pub(crate) fn projection(&self) -> impl Iterator<Item = &RuleV1MatchEvidence> {
        self.detectors
            .iter()
            .flat_map(|detector| detector.projection.iter())
    }
    pub(crate) fn detectors(&self) -> &[RuleV1DetectorSessionEvaluation] {
        &self.detectors
    }
    /// The matches of each matched rule, in detector order.
    pub(crate) fn groups(&self) -> impl Iterator<Item = &Group> {
        self.detectors
            .iter()
            .map(|detector| &detector.group)
            .filter(|group| group.matches > 0)
    }

    /// Keeps the evidence of every rule's matches at `level` and no other.
    /// `session` is the one this was evaluated from, and `left` counts the matches
    /// the source still has to show.
    pub(crate) fn retain(
        &mut self,
        level: Level,
        session: &impl ReadSession,
        left: &mut usize,
        budget: &mut RetentionBudget,
    ) -> Result<(), super::session::ProcessingError> {
        self.detectors
            .iter_mut()
            .try_for_each(|detector| detector.retain(level, session, left, budget))?;
        self.chains.show(Some(level), session, budget)
    }

    /// Gives each rule the digest and the IDs of its matches, for a session that was
    /// read before ([`RuleTallies::decide`]). `observed` gives the ID and the time of
    /// an observation, and `hash` what identifies the text of a field of it.
    pub(super) fn identify_matches(
        &mut self,
        observed: impl Fn(usize) -> (String, Option<OffsetDateTime>),
        hash: impl Fn(usize, super::SelectorId) -> Option<String>,
    ) {
        for detector in &mut self.detectors {
            if detector.unheld.is_empty() {
                continue;
            }
            let mut digest = Sha256::new();
            for unheld in &detector.unheld {
                let (observation_id, time) = observed(unheld.occurrence);
                let mut id = match_id(&detector.detector_id);
                for selector in unheld.selectors() {
                    if let Some(hash) = hash(unheld.occurrence, selector) {
                        let field = evidence_field(selector);
                        evidence_digest(&mut digest, field, &hash, &observation_id);
                        evidence_digest(&mut id, field, &hash, &observation_id);
                    }
                }
                add_match_id(&mut detector.match_ids, *unheld, id, time, None);
            }
            detector.digest = hex::encode(digest.finalize());
        }
    }

    /// The observations behind the matches kept at `level`, or behind all.
    pub(crate) fn occurrences(&self, level: Option<Level>) -> BTreeSet<usize> {
        self.detectors
            .iter()
            .flat_map(|detector| {
                let first = detector.group.matches - detector.unheld.len();
                let held = detector
                    .projection
                    .iter()
                    .map(|item| (item.place, item.occurrence));
                let unheld = detector.unheld.iter().map(|unheld| unheld.occurrence);
                held.chain((first..).zip(unheld))
                    .filter(move |(place, _)| {
                        level.is_none_or(|level| detector.group.keeps(level, *place))
                    })
                    .map(|(_, occurrence)| occurrence)
            })
            .collect()
    }
    /// [`Self::occurrences`] at `level`, with the steps of linked chains an event
    /// may show beside them.
    pub(crate) fn shown_occurrences(&self, level: Level) -> BTreeSet<usize> {
        let mut shown = self.occurrences(Some(level));
        let steps = self.chains.unshown.iter().map(|step| step.occurrence);
        shown.extend(steps.filter(|step| {
            let link = self.chains.places.get(step);
            link.is_some_and(|link| link.level() <= level.max(Level::FIRST))
        }));
        shown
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
        scoring: super::SessionScoring::default(),
    })
}

pub(crate) fn evaluate_rule_v1_session_with_budget(
    plan: &RuleV1CompatibilityPlan,
    observations: &[&CanonicalObservationV2],
    budget: &mut RetentionBudget,
) -> Result<RuleV1SessionEvaluation, RuleV1SessionError> {
    evaluate_rule_v1_session_with_tokens(plan, observations, budget, None)
}

pub(crate) fn evaluate_rule_v1_session_with_tokens(
    plan: &RuleV1CompatibilityPlan,
    observations: &[&CanonicalObservationV2],
    budget: &mut RetentionBudget,
    tokens: Option<&super::tokenization::SourceTokens<'_>>,
) -> Result<RuleV1SessionEvaluation, RuleV1SessionError> {
    let mut unevaluated = Vec::new();
    let mut readings = plan
        .detectors
        .iter()
        .map(|detector| DetectorReading::new(detector, budget))
        .collect::<Result<Vec<_>, _>>()?;
    // Every rule reads an observation before any reads the next, so a source
    // that runs out of work loses observations and never a rule.
    for (occurrence, observation) in observations.iter().enumerate() {
        let mut material = Material::default();
        let mut read = 0;
        let scored = budget
            .observation(|budget| {
                for reading in &mut readings {
                    reading.read(occurrence, observation, budget, &mut material, tokens)?;
                    read += 1;
                }
                Ok(())
            })
            .map_err(|_| RuleV1SessionError::Bounds)?;
        if scored.is_none() {
            readings[read..]
                .iter_mut()
                .for_each(|reading| not_read(&mut reading.aggregate));
            unevaluated.push(occurrence);
        }
    }
    let session = HeldObservations(observations);
    finish_session(plan, readings, unevaluated, &session, true, budget)
}

/// Decides one session from what its rules read of every observation. One that is
/// not `reported` lacks the IDs of its links, and its score is that of every match.
fn finish_session(
    plan: &RuleV1CompatibilityPlan,
    readings: Vec<DetectorReading<'_>>,
    mut unevaluated: Vec<usize>,
    session: &impl ReadSession,
    reported: bool,
    budget: &mut RetentionBudget,
) -> Result<RuleV1SessionEvaluation, RuleV1SessionError> {
    let mut detectors = Vec::with_capacity(readings.len());
    let mut matched_atomic_rule_ids = BTreeSet::new();
    // The observations each matched rule matched, for linked modifiers.
    let mut occurrences = BTreeMap::new();
    let mut unshown = Vec::new();
    for mut reading in readings {
        unshown.append(&mut reading.unshown);
        let (aggregate, matched) = reading.finish();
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
        RetentionBudget::validate_text(&rule.explanation)
            .map_err(|_| RuleV1SessionError::Bounds)?;
    }
    // The linked download modifier needs the downloaded content to run, as it
    // does for action findings. A modifier with a declared link needs its steps
    // within that link; one without keeps co-occurrence anywhere in the session.
    let mut withheld = BTreeSet::new();
    let mut linked = Vec::new();
    for modifier in plan.export.triggered_modifiers(&selected) {
        if !links(modifier) {
            continue;
        }
        let first = budget
            .linking(|budget| linked_steps(plan, modifier, &occurrences, session, 1, true, budget))
            .map_err(|_| RuleV1SessionError::Bounds)?;
        // A link that was not read is not claimed.
        if first.is_none() && unevaluated.is_empty() {
            unevaluated.extend(session.length().checked_sub(1));
        }
        let first = first.unwrap_or_default();
        if first.is_empty() {
            withheld.insert(modifier.id.as_str());
        } else {
            linked.push((modifier, first));
        }
    }
    let modifiers = plan
        .export
        .triggered_modifiers_without(&selected, &withheld);
    let link_ids = match reported {
        true => link_ids(plan, &modifiers, &occurrences, session, budget),
        false => LinkIds::default(),
    };
    let related = reported && plan.scoring == super::SessionScoring::Related;
    let related = related.then(|| related_ids(plan, &modifiers, &occurrences, session, budget));
    let mut chains = LinkedChains::default();
    let mut chain = chain_places(plan, &occurrences, &linked);
    mark_chain(&mut detectors, plan, &occurrences, &mut chain);
    if !linked.is_empty() && budget.limits_output() {
        chains.modifiers = linked
            .iter()
            .map(|(modifier, _)| modifier.id.clone())
            .collect();
        // A step some other rule matched is shown by it.
        unshown.retain(|matched: &Unheld| {
            !occurrences.iter().any(|(rule, at)| {
                rule != SHELL_RULE && at.binary_search(&matched.occurrence).is_ok()
            })
        });
        chains.unshown = unshown;
        chains.occurrences = std::mem::take(&mut occurrences);
        chains.places = chain;
        chains
            .show(None, session, budget)
            .map_err(|_| RuleV1SessionError::Bounds)?;
    }
    for modifier in plan
        .export
        .triggered_modifiers_without(&selected, &withheld)
        .into_iter()
        .filter(|modifier| modifier.score > 0)
    {
        RetentionBudget::validate_text(&modifier.explanation)
            .map_err(|_| RuleV1SessionError::Bounds)?;
    }
    let mut content = plan.export.evaluate_matched_without(&selected, &withheld)?;
    if let (Some(matches), Some(Ok(related))) = (&mut content, related) {
        let counted = |contribution: &RiskContribution| related.contains(contribution.id());
        matches.contributions.retain(counted);
        matches.score = telltale_schema::scoring::checked_risk_sum(&matches.contributions)?;
    }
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
        unevaluated,
        chains,
        link_ids,
    })
}

/// Identifies the links of every triggered modifier, not the first alone. This
/// has a budget of its own: it adds nothing to a source's detections and must
/// not cost it any. When that runs out, not all links are known. No link uses up
/// its start here: a second run of one download is a link of its own.
fn link_ids(
    plan: &RuleV1CompatibilityPlan,
    modifiers: &[&RuleV1CompatibilityModifier],
    occurrences: &BTreeMap<String, Vec<usize>>,
    session: &impl ReadSession,
    budget: &RetentionBudget,
) -> LinkIds {
    let budget = &mut budget.detached();
    let mut ids = LinkIds::default();
    for modifier in modifiers {
        let most = MAX_MATCH_IDS + 1;
        let found = linked_steps(plan, modifier, occurrences, session, most, false, budget);
        let found = found.unwrap_or_default();
        ids.all &= !found.is_empty() && found.len() < most;
        for steps in found {
            match link_id(&modifier.id, &steps, session, budget) {
                Ok(Some(id)) => ids.links.push((steps, id)),
                _ => ids.all = false,
            }
        }
    }
    ids
}

/// `None` when a step has no time.
fn link_id(
    modifier: &str,
    steps: &[usize],
    session: &impl ReadSession,
    budget: &mut RetentionBudget,
) -> Result<Option<ShortHash>, super::session::ProcessingError> {
    let mut id = match_id(modifier);
    for step in steps {
        let Some(time) = session.time(*step, budget)? else {
            return Ok(None);
        };
        let (observation_id, text) = session.step(*step, budget)?;
        add_part(&mut id, observation_id.as_bytes());
        id.update(time.unix_timestamp_nanos().to_le_bytes());
        id.update(text);
    }
    Ok(Some(short(id)))
}

/// Identifies what a step of a link runs. A source may give a command as the
/// call's arguments alone.
pub(super) fn step_text(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
) -> Result<ShortHash, super::session::ProcessingError> {
    let mut id = Sha256::new();
    for selector in [
        super::SelectorId::CompatCommand,
        super::SelectorId::CompatArguments,
    ] {
        let text = read_evidence(selector, observation, budget, |text, budget| {
            budget.charge(text.len())?;
            Ok(evidence_hash(text))
        })?;
        add_part(&mut id, text.unwrap_or_default().as_bytes());
    }
    Ok(short(id))
}

/// The first half of a hash.
pub(super) type ShortHash = [u8; 16];

fn short(hasher: Sha256) -> ShortHash {
    let mut hash = [0; 16];
    hash.copy_from_slice(&hasher.finalize()[..16]);
    hash
}

fn add_part(id: &mut Sha256, part: &[u8]) {
    id.update((part.len() as u64).to_le_bytes());
    id.update(part);
}

/// Begins what identifies a match of a rule, or a link of a modifier.
fn match_id(rule_id: &str) -> Sha256 {
    let mut id = Sha256::new();
    add_part(&mut id, rule_id.as_bytes());
    id
}

/// Adds a match, of which `id` has the fields, to the last ones.
fn add_match_id(
    ids: &mut VecDeque<MatchId>,
    matched: Unheld,
    mut id: Sha256,
    time: Option<OffsetDateTime>,
    request: Option<usize>,
) {
    let hash = time.map(|time| {
        id.update(time.unix_timestamp_nanos().to_le_bytes());
        short(id)
    });
    if ids.len() == MAX_MATCH_IDS {
        ids.pop_front();
    }
    ids.push_back(MatchId {
        occurrence: matched.occurrence,
        hash,
        request,
    });
}

/// Whether a session has to show the modifier's steps linked.
fn links(modifier: &RuleV1CompatibilityModifier) -> bool {
    modifier.link.is_some() || super::actions::linked_modifier(modifier)
}

/// The IDs of the session's strongest group of related matches, given the
/// `modifiers` that apply. It works on a budget of its own, and on failure the
/// caller keeps every contribution.
fn related_ids(
    plan: &RuleV1CompatibilityPlan,
    modifiers: &[&RuleV1CompatibilityModifier],
    occurrences: &BTreeMap<String, Vec<usize>>,
    session: &impl ReadSession,
    budget: &RetentionBudget,
) -> Result<BTreeSet<String>, super::session::ProcessingError> {
    use super::{modifier_link::session_steps, related};
    let budget = &mut budget.detached();
    let steps = session_steps(&plan.export, None, occurrences, session, budget)?;
    let mut linked = Vec::<related::Link<'_>>::new();
    let most = usize::MAX;
    for &modifier in modifiers {
        let supports = match links(modifier) {
            true => linked_steps(plan, modifier, occurrences, session, most, false, budget)?,
            false => vec![related::co_occurrence(
                &plan.export,
                modifier,
                &steps,
                budget,
            )?],
        };
        linked.extend(supports.into_iter().map(|support| (modifier, support)));
    }
    let batches = session.call_batches(budget)?;
    related::strongest(&plan.export, &steps, &linked, &batches, related::MAX_WORK)
}

/// The observations behind each of the first `most` links of a modifier that
/// [`links`]. One start completes one link if a link `uses_up` its own.
fn linked_steps(
    plan: &RuleV1CompatibilityPlan,
    modifier: &RuleV1CompatibilityModifier,
    occurrences: &BTreeMap<String, Vec<usize>>,
    session: &impl ReadSession,
    most: usize,
    uses_up: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<usize>>, super::session::ProcessingError> {
    use super::modifier_link::{links_in_session, session_steps};
    match &modifier.link {
        _ if super::actions::linked_modifier(modifier) => {
            session.download_runs(most, uses_up, budget)
        }
        Some(link) => {
            let steps = session_steps(&plan.export, Some(modifier), occurrences, session, budget)?;
            links_in_session(modifier, link, &steps, most, uses_up, budget)
        }
        None => Ok(Vec::new()),
    }
}

/// The observations behind the links of each modifier, whose evidence shows why
/// it applies, with the link that is shown first.
fn chain_places(
    plan: &RuleV1CompatibilityPlan,
    occurrences: &BTreeMap<String, Vec<usize>>,
    linked: &[(&RuleV1CompatibilityModifier, Vec<Vec<usize>>)],
) -> BTreeMap<usize, Link> {
    let mut chain = BTreeMap::<usize, Link>::new();
    for (modifier, links) in linked {
        for (place, support) in links.iter().enumerate() {
            // Every rule that matched one of its steps.
            let steps = plan.export.rules().iter().filter(|rule| {
                occurrences.get(&rule.id).is_some_and(|matched| {
                    support.iter().any(|at| matched.binary_search(at).is_ok())
                })
            });
            let weight = Weight::of_chain(modifier.score, steps.map(rule_contribution));
            let link = Link::new(weight, place, links.len());
            for occurrence in support {
                let kept = chain.entry(*occurrence).or_insert(link);
                if link.level() < kept.level() {
                    *kept = link;
                }
            }
        }
    }
    chain
}

/// Marks the matches behind the links, and what contributes most.
fn mark_chain(
    detectors: &mut [RuleV1DetectorSessionEvaluation],
    plan: &RuleV1CompatibilityPlan,
    occurrences: &BTreeMap<String, Vec<usize>>,
    chain: &mut BTreeMap<usize, Link>,
) {
    for (detector, rule) in detectors.iter_mut().zip(plan.export.rules()) {
        let Some(matched) = occurrences
            .get(&detector.detector_id)
            .filter(|_| detector.group.matches > 0)
        else {
            continue;
        };
        let (severity, score) = rule_contribution(rule);
        detector.group.weight = Weight::new(severity, score);
        detector.group.chain = chain
            .iter()
            .filter_map(|(occurrence, link)| {
                let place = matched.binary_search(occurrence).ok()?;
                (place < detector.group.matches).then_some((place, *link))
            })
            .collect();
    }
    let best = retention::mark_best(detectors.iter_mut().map(|detector| &mut detector.group));
    chain.values_mut().for_each(|link| link.keep_if(best));
}

/// What a session with linked chains keeps to show more of them once its source
/// shows less.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
struct LinkedChains {
    modifiers: Vec<String>,
    /// The observations each matched rule matched.
    occurrences: BTreeMap<String, Vec<usize>>,
    /// The observations behind the links that are known.
    places: BTreeMap<usize, Link>,
    /// Steps that only [`SHELL_RULE`] matched, which shows no match but its first.
    unshown: Vec<Unheld>,
    /// The evidence of those that a link rests on, with the lowest level that
    /// shows it. Only an event that leaves out other matches holds it.
    steps: Vec<(Level, RuleV1MatchEvidence)>,
}

impl LinkedChains {
    /// Builds the evidence of the steps nothing else shows, up to `level` or of
    /// the first links. It counts as detail and not against what the source may
    /// retain, and its work as reporting.
    fn show(
        &mut self,
        level: Option<Level>,
        session: &impl ReadSession,
        budget: &mut RetentionBudget,
    ) -> Result<(), super::session::ProcessingError> {
        self.steps.clear();
        for matched in &self.unshown {
            let Some(shown) = self
                .places
                .get(&matched.occurrence)
                .map(|link| link.level())
            else {
                continue;
            };
            if level.map_or(shown > Level::FIRST, |level| shown > level) {
                continue;
            }
            if !budget.keeps_detail() {
                break;
            }
            // Half of what is left, as each step but the last leaves the others
            // theirs.
            let items = budget.unretained(|budget| {
                budget.reporting(1, 2, |budget| {
                    let at = (matched.occurrence, usize::MAX);
                    session.evidence(SHELL_RULE, at, *matched, budget)
                })
            })?;
            let items = items.unwrap_or_default();
            let bytes = items
                .iter()
                .map(|item| item.evidence.redacted_value.len() + 256);
            budget.add_detail(bytes.sum());
            self.steps
                .extend(items.into_iter().map(|item| (shown, item)));
        }
        Ok(())
    }
}

/// The rule that credits a session for its first shell command. It matches every
/// command, and evidence shows the first one alone. So when that one is no longer
/// read, the next takes its place: its match is no news by itself. No property of
/// a rule says this; a test fails when another bundled rule matches everything.
pub(super) const SHELL_RULE: &str = "execution.shell";

/// One rule's reading of a session, observation by observation.
struct DetectorReading<'a> {
    detector: &'a CompiledObservationMatchDetector,
    aggregate: RuleV1DetectorSessionEvaluation,
    /// The observations it matched.
    matched: Vec<usize>,
    /// The matches it does not show whatever the source holds.
    unshown: Vec<Unheld>,
    /// [`evidence_digest`] over the matches so far.
    digest: Sha256,
    requests: RequestMatches,
}

/// The sanitized text and hash of each field some rule matched in one
/// observation. Never raw text.
#[derive(Default)]
pub(super) struct Material {
    shown: BTreeMap<super::SelectorId, FieldEvidence>,
    /// The hashes of fields whose text is not shown, `None` for one without text.
    hashes: BTreeMap<super::SelectorId, Option<String>>,
}

impl Material {
    /// The hash of what a match of `selector` is about.
    fn hash(
        &mut self,
        selector: super::SelectorId,
        observation: &CanonicalObservationV2,
        budget: &mut RetentionBudget,
    ) -> Result<Option<&str>, super::session::ProcessingError> {
        if let Some(shown) = self.shown.get(&selector) {
            return Ok(Some(&shown.hash));
        }
        let hash = match self.hashes.entry(selector) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(read_evidence(
                selector,
                observation,
                budget,
                |value, budget| {
                    budget.charge(value.len())?;
                    Ok(match_hash(selector, observation, value).0)
                },
            )?),
        };
        Ok(hash.as_deref())
    }
}

impl<'a> DetectorReading<'a> {
    fn new(
        detector: &'a CompiledObservationMatchDetector,
        budget: &mut RetentionBudget,
    ) -> Result<Self, RuleV1SessionError> {
        retain_text(budget, detector.detector().id())?;
        Ok(Self {
            detector,
            aggregate: RuleV1DetectorSessionEvaluation {
                detector_id: detector.detector().id().to_owned(),
                ..RuleV1DetectorSessionEvaluation::default()
            },
            matched: Vec::new(),
            unshown: Vec::new(),
            digest: Sha256::new(),
            requests: RequestMatches::default(),
        })
    }

    /// Reads the next observation. A failure leaves this reading as it was.
    fn read(
        &mut self,
        occurrence: usize,
        observation: &CanonicalObservationV2,
        budget: &mut RetentionBudget,
        material: &mut Material,
        tokens: Option<&super::tokenization::SourceTokens<'_>>,
    ) -> Result<(), super::session::ProcessingError> {
        let id = self.detector.detector().id();
        let outcome = outcome_of(self.detector, observation, budget, tokens)?;
        if outcome.status == EvaluationStatus::EvaluatedMatch {
            budget.charge(1)?;
            // Shell credit is score-once session context, not a per-action
            // finding. Retain its first matching observation only, but evaluate
            // and count all later observations so failures and other detectors
            // remain visible.
            if id != SHELL_RULE || self.aggregate.evaluated_match_count == 0 {
                self.show(occurrence, observation, &outcome.paths, budget, material)?;
            } else {
                self.unshown.push(
                    Unheld::new(occurrence, &outcome.paths)
                        .map_err(|_| super::session::ProcessingError::Bounds)?,
                );
            }
            self.matched.push(occurrence);
        }
        add_outcome(&mut self.aggregate, outcome);
        Ok(())
    }

    /// Retains a match's evidence. Past a bound the source shows only the
    /// matches selected once all of them are known. What identifies the match is
    /// read either way, as part of scoring, so that the digest does not depend on
    /// what the source shows or has work left for. When the work ends there, the
    /// match does not count: its observation is reported as not evaluated.
    fn show(
        &mut self,
        occurrence: usize,
        observation: &CanonicalObservationV2,
        paths: &[String],
        budget: &mut RetentionBudget,
        material: &mut Material,
    ) -> Result<(), super::session::ProcessingError> {
        let place = self.aggregate.group.matches;
        let unheld =
            Unheld::new(occurrence, paths).map_err(|_| super::session::ProcessingError::Bounds)?;
        let shown = if budget.is_limited() {
            None
        } else {
            let shown = budget.on(Account::Detail, |budget| {
                budget.within(usize::MAX, |budget| {
                    evidence_of(
                        &self.aggregate.detector_id,
                        observation,
                        (occurrence, place),
                        unheld,
                        budget,
                        material,
                    )
                })
            })?;
            if shown.is_none() {
                budget.limit_output();
            }
            shown
        };
        let mut digest = self.digest.clone();
        let mut id = match_id(&self.aggregate.detector_id);
        let (mut text, mut fields) = (Sha256::new(), 0);
        let mut identify = |field: &str, hash: &str| {
            add_part(&mut text, field.as_bytes());
            add_part(&mut text, hash.as_bytes());
            fields += 1;
            evidence_digest(&mut digest, field, hash, observation.observation_id());
            evidence_digest(&mut id, field, hash, observation.observation_id());
        };
        if let Some(shown) = &shown {
            for item in shown {
                let hash = item.evidence.hash.as_deref().unwrap_or_default();
                identify(&item.evidence.field, hash);
            }
        } else {
            for selector in unheld.selectors() {
                if let Some(hash) = material.hash(selector, observation, budget)? {
                    identify(evidence_field(selector), hash);
                }
            }
        }
        self.digest = digest;
        let time = observation.occurred_at();
        let time = time.and_then(|time| OffsetDateTime::parse(time.as_str(), &Rfc3339).ok());
        // A field without text can hold anything.
        let request = (time.is_some() && fields == unheld.selectors().count())
            .then(|| self.requests.repeated(observation, unheld, short(text)))
            .flatten();
        add_match_id(&mut self.aggregate.match_ids, unheld, id, time, request);
        self.aggregate.group.matches += 1;
        self.aggregate.group.width = self.aggregate.group.width.max(paths.len());
        self.aggregate.evidence_count += shown.as_ref().map_or(paths.len(), Vec::len);
        match shown {
            Some(shown) => self.aggregate.projection.extend(shown),
            None => self.aggregate.unheld.push(unheld),
        }
        Ok(())
    }

    fn finish(mut self) -> (RuleV1DetectorSessionEvaluation, Vec<usize>) {
        self.aggregate.matched_selector_paths.sort();
        self.aggregate.matched_selector_paths.dedup();
        if self.aggregate.group.matches > 0 {
            self.aggregate.digest = hex::encode(self.digest.finalize());
        }
        (self.aggregate, self.matched)
    }
}

/// What one rule says of one observation.
fn outcome_of(
    detector: &CompiledObservationMatchDetector,
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
    tokens: Option<&super::tokenization::SourceTokens<'_>>,
) -> Result<ObservationOutcome, super::session::ProcessingError> {
    let id = detector.detector().id();
    let typed = tokens.and_then(|t| t.session_matcher(id, observation));
    let withheld = tokens.is_some_and(|t| t.message_withheld(observation));
    detector.try_evaluate_with(observation, budget, typed, withheld)
}

/// The rules' counts of one session, whose observations are read in any order
/// and not held.
#[derive(Clone, Default)]
pub(super) struct RuleTallies(Vec<RuleV1DetectorSessionEvaluation>);

impl RuleTallies {
    pub(super) fn new(plan: &RuleV1CompatibilityPlan) -> Self {
        let named = |detector: &CompiledObservationMatchDetector| RuleV1DetectorSessionEvaluation {
            detector_id: detector.detector().id().to_owned(),
            ..RuleV1DetectorSessionEvaluation::default()
        };
        Self(plan.detectors.iter().map(named).collect())
    }

    /// Reads one observation and gives the rules it matched, by their place in
    /// the plan, with the selectors each matched. `None` when the source had no
    /// work left for some rule.
    pub(super) fn read(
        &mut self,
        plan: &RuleV1CompatibilityPlan,
        observation: &CanonicalObservationV2,
        budget: &mut RetentionBudget,
        tokens: Option<&super::tokenization::SourceTokens<'_>>,
    ) -> Result<(Vec<(usize, u16)>, bool), super::session::ProcessingError> {
        let mut matched = Vec::new();
        let mut read = 0;
        let scored = budget.observation(|budget| {
            for (rule, (detector, tally)) in plan.detectors.iter().zip(&mut self.0).enumerate() {
                let outcome = outcome_of(detector, observation, budget, tokens)?;
                if outcome.status == EvaluationStatus::EvaluatedMatch {
                    budget.charge(1)?;
                    let paths = Unheld::new(0, &outcome.paths)
                        .map_err(|_| super::session::ProcessingError::Bounds)?
                        .paths;
                    matched.push((rule, paths));
                }
                add_outcome(tally, outcome);
                read += 1;
            }
            Ok(())
        })?;
        if scored.is_none() {
            self.0[read..].iter_mut().for_each(not_read);
        }
        Ok((matched, scored.is_some()))
    }

    pub(super) fn any_not_evaluated(&self) -> bool {
        self.0.iter().any(|tally| tally.not_evaluated_count != 0)
    }

    /// Decides the session. `matched` holds the matches of each rule in session
    /// order, and `unevaluated` the observations some rule did not read. What
    /// identifies the matches is left out;
    /// see [`RuleV1SessionEvaluation::identify_matches`]. Before the last observation
    /// was read, the session is not `reported`.
    pub(super) fn decide(
        self,
        plan: &RuleV1CompatibilityPlan,
        (matched, unevaluated): (Vec<Vec<Unheld>>, Vec<usize>),
        session: &impl ReadSession,
        reported: bool,
        budget: &mut RetentionBudget,
    ) -> Result<RuleV1SessionEvaluation, super::session::ProcessingError> {
        let mut readings = Vec::with_capacity(self.0.len());
        for ((detector, mut aggregate), mut unheld) in
            plan.detectors.iter().zip(self.0).zip(matched)
        {
            budget.retain_text(&aggregate.detector_id)?;
            let occurrences = unheld.iter().map(|matched| matched.occurrence).collect();
            // See `DetectorReading::read`.
            let unshown = if aggregate.detector_id == SHELL_RULE && !unheld.is_empty() {
                unheld.split_off(1)
            } else {
                Vec::new()
            };
            let width = |matched: &Unheld| matched.paths.count_ones() as usize;
            aggregate.group.matches = unheld.len();
            aggregate.group.width = unheld.iter().map(width).max().unwrap_or_default();
            aggregate.evidence_count = unheld.iter().map(width).sum();
            aggregate.unheld = unheld;
            readings.push(DetectorReading {
                detector,
                aggregate,
                matched: occurrences,
                unshown,
                digest: Sha256::new(),
                requests: RequestMatches::default(),
            });
        }
        finish_session(plan, readings, unevaluated, session, reported, budget)
            .map_err(|error| error.processing_error())
    }
}

/// The evidence of one match: an item for each field it names that has text.
fn evidence_of(
    rule_id: &str,
    observation: &CanonicalObservationV2,
    at: (usize, usize),
    matched: Unheld,
    budget: &mut RetentionBudget,
    material: &mut Material,
) -> Result<Vec<RuleV1MatchEvidence>, super::session::ProcessingError> {
    let time = observation.occurred_at().map(|time| time.as_str());
    let observed = (observation.observation_id(), time);
    evidence_from(
        rule_id,
        observed,
        at,
        matched,
        budget,
        material,
        |selector, budget| evidence_material(selector, observation, budget),
    )
}

/// [`evidence_of`] a match in an observation with this ID and time, of which
/// `read` gives the sanitized text and the hash of a field.
pub(super) fn evidence_from(
    rule_id: &str,
    observed: (&str, Option<&str>),
    at: (usize, usize),
    matched: Unheld,
    budget: &mut RetentionBudget,
    material: &mut Material,
    mut read: impl FnMut(
        super::SelectorId,
        &mut RetentionBudget,
    ) -> Result<Option<FieldEvidence>, super::session::ProcessingError>,
) -> Result<Vec<RuleV1MatchEvidence>, super::session::ProcessingError> {
    let mut items = Vec::new();
    for selector in matched.selectors() {
        let path = selector.as_str();
        budget.charge(path.len())?;
        let material = match material.shown.entry(selector) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let Some(material) = read(selector, budget)? else {
                    continue;
                };
                // Its capacity and each rule's projection are charged
                // independently before retention.
                budget.consume(1, 8 + path.len() + material.text.len() + 64)?;
                entry.insert(material)
            }
        };
        items.push(RuleV1MatchEvidence::retained(
            rule_id,
            observed,
            at,
            evidence_field(selector),
            material,
            budget,
        )?);
    }
    Ok(items)
}

fn add_outcome(aggregate: &mut RuleV1DetectorSessionEvaluation, outcome: ObservationOutcome) {
    match outcome.status {
        EvaluationStatus::EvaluatedMatch => {
            aggregate.evaluated_match_count += 1;
            aggregate.outcome = max_outcome(aggregate.outcome, RuleV1DetectorOutcome::Match);
            for path in outcome.paths {
                if !aggregate.matched_selector_paths.contains(&path) {
                    aggregate.matched_selector_paths.push(path);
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
            if let Some(reason) = outcome.reason {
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

/// Counts an observation a rule did not read.
fn not_read(aggregate: &mut RuleV1DetectorSessionEvaluation) {
    aggregate.not_evaluated_count += 1;
    aggregate.outcome = max_outcome(aggregate.outcome, RuleV1DetectorOutcome::Indeterminate);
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
    budget: &mut RetentionBudget,
    values: Vec<String>,
) -> Result<Vec<String>, RuleV1SessionError> {
    for value in &values {
        retain_text(budget, value)?;
    }
    Ok(values)
}

fn retain_text(budget: &mut RetentionBudget, value: &str) -> Result<(), RuleV1SessionError> {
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
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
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
    let given = if reading.given_paths && !fields.iter().any(|(name, _)| *name == "file_path") {
        given_paths(observation, budget)?
    } else {
        Vec::new()
    };
    fields.extend(given.iter().map(|paths| ("file_path", paths.as_str())));
    let mut paths = matcher
        .try_matching_fields(&fields, &mut |bytes| budget.charge(bytes))?
        .iter()
        .map(|(name, _)| format!("compat.v1.{name}"))
        .collect::<Vec<_>>();
    // A match and what excludes it are of one field, so each command is one: no match
    // goes over two commands, and what excludes one says nothing of the others.
    let mut wrapped = Vec::new();
    if targets.iter().any(|target| *target == "command") {
        wrapped.extend(wrapped_commands(observation));
    }
    for command in &wrapped {
        budget.charge(1)?;
        let field = [("command", *command)];
        let found = matcher.try_matching_fields(&field, &mut |bytes| budget.charge(bytes))?;
        if !found.is_empty() {
            paths.push("compat.v1.command".to_owned());
            break;
        }
    }
    // Beside its own patterns, a bundled rule with a command reading takes the
    // action view's reading (object-storage and GitHub CLI uploads, a Python
    // one-liner's fetch that runs), which selects each command field: what an
    // action reads, a session event does.
    let transfer_fields = fields
        .iter()
        .map(|(name, _)| *name)
        .chain(wrapped.first().map(|_| "command"))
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

/// The commands of a call that holds calls of other tools, as a code-mode script does,
/// where none of them stands for the call.
fn wrapped_commands(observation: &CanonicalObservationV2) -> impl Iterator<Item = &str> {
    let operation = match observation.body() {
        ObservationBody::Tool(tool) => tool.operation(),
        _ => None,
    };
    let operation = operation.filter(|operation| {
        operation.replaces_command() && !observation.facets().contains_key("command.text")
    });
    let commands = operation
        .into_iter()
        .flat_map(|operation| operation.commands());
    commands.map(String::as_str)
}

/// The files a call without a command is given to read, for the rules
/// that read them beside the `file_path` field (`SessionReading::given_paths`) and
/// for what their matches show.
fn given_paths(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
) -> Result<Vec<String>, super::session::ProcessingError> {
    let ObservationBody::Tool(tool) = observation.body() else {
        return Ok(Vec::new());
    };
    if observation.stage() == ObservationStage::ToolResultReturned {
        return Ok(Vec::new());
    }
    budget.charge(tool_arguments::argument_key_bytes(
        tool.arguments_or_operands(),
    ))?;
    let paths = tool_arguments::tool_read_paths(tool, true);
    budget.charge(paths.iter().map(String::len).sum())?;
    Ok(paths)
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

/// What a match of `rule` contributes to its session.
pub(super) fn rule_contribution(rule: &RuleV1CompatibilityRule) -> (Severity, u64) {
    let severity = Severity::parse(&rule.severity).unwrap_or(Severity::Informational);
    (severity, rule.score)
}

fn severity(value: &str) -> Result<Severity, RuleCompileError> {
    Severity::parse(value).ok_or(RuleCompileError::InvalidSeverity)
}

#[cfg(test)]
mod tests;
