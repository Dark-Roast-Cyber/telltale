//! Action interpretation beside the frozen session compatibility view. No I/O.
use self::downloads::Downloads;
use self::links::{Commands, Execution, Linked, Place, SessionLinks};
use super::Severity;
use super::modifier_link::Told;
use super::retention::Weight;
use super::session::{Account, ProcessingError, RetentionBudget};
use super::tool_arguments::{self, ArgumentReading};
use crate::process_chain::{statement_spans, tokenize};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use telltale_rules::command_effect::{self, scheme};
use telltale_rules::{
    ModifierLink, ModifierLinkOrder, RuleV1CompatibilityExport, RuleV1CompatibilityModifier,
    RuleV1CompatibilityRule, RuleV1ContentMatcher,
};
use telltale_schema::destination_facts::DestinationFacts;
use telltale_schema::event::{
    EvidenceExcerpt, FarNames, PrivacySanitizer, ShownWords, WITHHELD, terminal_identifier,
    terminal_session_id, terminal_tool_label,
};
use telltale_schema::observation::*;
use telltale_schema::scoring::{RiskContribution, RiskContributionType};
use telltale_schema::tokenization::Slot;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const ACTION_SEMANTICS_VERSION: u32 = 3;
/// Versions what the action view reads, the shared transfer reading included.
const NATIVE_ACTION_PROFILE_VERSION: u32 = 22;
pub const REPLAY_ALGORITHM_VERSION: u32 = 1;
/// Canonical action-only content; the frozen Event3 modifier remains unchanged.
pub const DEFAULT_ACTION_DOWNLOAD_LINK_SCORE: u64 = 50;
const ACTION_CHAIN_WINDOW_SECONDS: u64 = 900;

/// Description from the action semantic owner, not compatibility YAML inference.
pub struct ActionModifierSemantics {
    pub score: u64,
    pub ordered: bool,
    pub within_seconds: Option<u64>,
    /// How many tool calls apart a declared link's steps may be.
    pub within_calls: Option<u32>,
    pub link: Option<&'static str>,
}
pub(crate) fn modifier_semantics(
    modifier: &RuleV1CompatibilityModifier,
    bundled: &BundledProfiles,
    options: &DetailedEvaluationOptions,
) -> ActionModifierSemantics {
    let kind = ModifierKind::of(modifier);
    let (ordered, within_seconds, within_calls) = match kind {
        ModifierKind::ArtifactLinked | ModifierKind::Sequence => {
            (true, Some(ACTION_CHAIN_WINDOW_SECONDS), None)
        }
        ModifierKind::Declared(link) => (
            link.order == ModifierLinkOrder::Declared,
            link.minutes.map(|minutes| u64::from(minutes) * 60),
            Some(link.calls),
        ),
        ModifierKind::SameAction => (false, None, None),
    };
    let linked = matches!(kind, ModifierKind::ArtifactLinked);
    ActionModifierSemantics {
        score: if linked {
            linked_score(modifier, bundled, options)
        } else {
            modifier.score
        },
        ordered,
        within_seconds,
        within_calls,
        link: linked.then_some("downloaded_artifact"),
    }
}

/// How the action view evaluates a modifier. The download link is recognized
/// before an explicit link. A modifier with neither keeps the action semantics
/// it had before links: categories in declared order within the chain window,
/// or same-action rule IDs.
#[derive(Clone, Copy)]
enum ModifierKind<'a> {
    ArtifactLinked,
    Declared(&'a ModifierLink),
    Sequence,
    SameAction,
}
impl<'a> ModifierKind<'a> {
    fn of(modifier: &'a RuleV1CompatibilityModifier) -> Self {
        match &modifier.link {
            _ if linked_modifier(modifier) => Self::ArtifactLinked,
            Some(link) => Self::Declared(link),
            None if modifier.when_all_categories.is_empty() => Self::SameAction,
            None => Self::Sequence,
        }
    }
}

/// An export's session-linked modifiers by kind, each group in declaration
/// order. Only the first download-linked modifier is evaluated. Same-action
/// modifiers stay with `triggered_modifiers`, which owns their eligibility.
#[derive(Clone)]
struct ModifierGroups<'a> {
    sequences: Vec<&'a RuleV1CompatibilityModifier>,
    declared: Vec<(&'a RuleV1CompatibilityModifier, &'a ModifierLink)>,
    artifact: Option<&'a RuleV1CompatibilityModifier>,
}
impl<'a> ModifierGroups<'a> {
    fn new(export: &'a RuleV1CompatibilityExport) -> Self {
        let mut groups = Self {
            sequences: Vec::new(),
            declared: Vec::new(),
            artifact: None,
        };
        for modifier in export.modifiers() {
            match ModifierKind::of(modifier) {
                ModifierKind::ArtifactLinked => {
                    groups.artifact.get_or_insert(modifier);
                }
                ModifierKind::Declared(link) => groups.declared.push((modifier, link)),
                ModifierKind::Sequence => groups.sequences.push(modifier),
                ModifierKind::SameAction => {}
            }
        }
        groups
    }
}

/// The rationales a source's records show. They are the rules' own text, so
/// each is redacted once and not again for every action.
#[derive(Default)]
struct Rationales {
    redacted: RefCell<BTreeMap<String, String>>,
    shown: RefCell<BTreeMap<String, String>>,
}
impl Rationales {
    /// A rule's explanation as a contribution holds it.
    fn redacted(
        &self,
        explanation: &str,
        budget: &mut RetentionBudget,
    ) -> Result<String, ProcessingError> {
        once(&self.redacted, explanation, budget, redact)
    }

    /// A contribution's rationale as a record shows it.
    fn shown(
        &self,
        rationale: &str,
        budget: &mut RetentionBudget,
    ) -> Result<String, ProcessingError> {
        once(&self.shown, rationale, budget, |text, budget| {
            PrivacySanitizer::try_sanitize_record_rationale(text, &mut |bytes| budget.charge(bytes))
        })
    }
}

/// `sanitize` of `text`, kept in `known`: later uses only copy it.
fn once(
    known: &RefCell<BTreeMap<String, String>>,
    text: &str,
    budget: &mut RetentionBudget,
    sanitize: impl FnOnce(&str, &mut RetentionBudget) -> Result<String, ProcessingError>,
) -> Result<String, ProcessingError> {
    if let Some(sanitized) = known.borrow().get(text) {
        budget.charge(text.len() + sanitized.len())?;
        return Ok(sanitized.clone());
    }
    // The rule's text is no cost of the call that is first to show it.
    let sanitized = budget.on(Account::Own, |budget| sanitize(text, budget))?;
    known
        .borrow_mut()
        .insert(text.to_owned(), sanitized.clone());
    Ok(sanitized)
}

/// Records a modifier on the action: its ID, and its contribution when
/// `score` is positive.
fn record_modifier(
    modifier: &RuleV1CompatibilityModifier,
    score: u64,
    ids: &mut BTreeSet<String>,
    contributions: &mut Vec<RiskContribution>,
    rationales: &Rationales,
    budget: &mut RetentionBudget,
) -> Result<(), ProcessingError> {
    ids.insert(modifier.id.clone());
    if score > 0 {
        contributions.push(
            RiskContribution::new(
                &modifier.id,
                RiskContributionType::ChainModifier,
                score,
                rationales.redacted(&modifier.explanation, budget)?,
            )
            .map_err(|_| ProcessingError::Evaluation)?,
        );
    }
    Ok(())
}

/// Options for a detailed scan: context neighbors, the linked download
/// score and the process-chain owner.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct DetailedEvaluationOptions {
    /// Which same-session neighbors each action carries.
    pub context: ContextOptions,
    /// Explicit action-only linked correlation score. None selects canonical
    /// bundled action content (50); modified effective modifier scores survive.
    pub linked_download_score: Option<u64>,
    /// Core facade opt-in to its bundled process-chain owner; never a second pass.
    pub process_chain: bool,
    /// Whether a call completes a chain for good only once it has a successful
    /// result. A chain's first step completes it once; with this, a call that has
    /// no result, or one that reports an error, leaves the step for a later call.
    /// A chain with `within_calls` ends by that distance and leaves its first step
    /// for every call within it: one that did run may have been harmless. For hosts
    /// that evaluate calls before they run, where a stopped call is tried again.
    ///
    /// The same holds for process chains: a command that matched one before, or
    /// completed a correlation, is reported again unless the same command finished
    /// without an error before it, also as an event of the session. A result is of the
    /// last call before it with its call ID, and finishes none where two wait for one.
    /// It counts only for what comes after it.
    /// Off, a call counts as run.
    pub chains_need_results: bool,
    /// Rules, by ID, that a host records and does not act on. They match, score and
    /// complete chains as ever, and [`ActionFinding::remainder`] says what an action
    /// comes to without them. One thing is added to the findings: a chain that such a
    /// rule completed is reported again for a later action that completes it without
    /// the rule. The semantic identity names these rules. Empty, nothing changes.
    pub set_apart: BTreeSet<String>,
}
impl DetailedEvaluationOptions {
    /// Checks the bounds: at most 32 neighbors either side and a linked
    /// score of at most 100.
    pub fn validate(&self) -> Result<(), ProcessingError> {
        if self.context.before > 32
            || self.context.after > 32
            || self.linked_download_score.is_some_and(|score| score > 100)
        {
            Err(ProcessingError::Bounds)
        } else {
            Ok(())
        }
    }
}

/// The identity of one host-facing action group within a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionCoordinate(String);
impl ActionCoordinate {
    /// The coordinate's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Privacy-safe projection of one authoritative DetectorResult -> Signal ->
/// Finding. Its risk is never the host action's aggregate score.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanonicalActionFinding {
    finding_id: String,
    signal_ids: Vec<String>,
    observation_ids: Vec<String>,
    detector_id: String,
    finding_kind: String,
    category: String,
    severity: Severity,
    risk_points: Option<u8>,
}
impl CanonicalActionFinding {
    fn from_finding(
        finding: &super::Finding,
        budget: &mut RetentionBudget,
    ) -> Result<Self, ProcessingError> {
        Ok(Self {
            finding_id: finding.finding_id().into(),
            signal_ids: finding.signal_ids().to_vec(),
            observation_ids: finding.observation_ids().to_vec(),
            detector_id: safe_identifier("rule", finding.detectors()[0].id(), budget)?,
            finding_kind: finding.finding_kind().as_str().into(),
            category: safe_identifier("category", finding.category(), budget)?,
            severity: finding.severity(),
            risk_points: finding.risk_points(),
        })
    }
    /// The native finding ID.
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }
    /// The signals the finding grouped.
    pub fn signal_ids(&self) -> &[String] {
        &self.signal_ids
    }
    /// The observations the finding cites.
    pub fn observation_ids(&self) -> &[String] {
        &self.observation_ids
    }
    /// The detecting rule's ID, or an opaque marker.
    pub fn detector_id(&self) -> &str {
        &self.detector_id
    }
    /// The finding kind's wire name.
    pub fn finding_kind(&self) -> &str {
        &self.finding_kind
    }
    /// The finding's category, or an opaque marker.
    pub fn category(&self) -> &str {
        &self.category
    }
    /// The finding's severity.
    pub fn severity(&self) -> Severity {
        self.severity
    }
    /// The finding's own risk points, when scored.
    pub fn risk_points(&self) -> Option<u8> {
        self.risk_points
    }
}

/// Whether an action rests on one signal or a correlation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionFindingKind {
    /// One action's own signals.
    Atomic,
    /// A correlation across actions.
    Correlation,
}
impl ActionFindingKind {
    /// The kind's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Atomic => "atomic",
            Self::Correlation => "correlation",
        }
    }
}

/// Privacy-safe ledger entry. Unlike the internal contribution primitive its
/// outward ID may be an opaque terminal identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionContribution {
    id: String,
    points: u64,
    contribution_type: RiskContributionType,
    rationale: String,
}
impl ActionContribution {
    /// The contribution's ID, or an opaque marker.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The points contributed.
    pub fn points(&self) -> u64 {
        self.points
    }
    /// What kind of contribution this is.
    pub fn contribution_type(&self) -> RiskContributionType {
        self.contribution_type
    }
    /// A redaction-safe rationale.
    pub fn rationale(&self) -> &str {
        &self.rationale
    }
}

/// Neighbors counted in canonical session order, before eligibility filtering.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ContextOptions {
    /// Neighbors before the action, at most 32.
    pub before: usize,
    /// Neighbors after the action, at most 32.
    pub after: usize,
    /// Include redacted user message text.
    pub user_text: bool,
    /// Include redacted assistant message text.
    pub assistant_text: bool,
    /// Include redacted tool call arguments.
    pub tool_arguments: bool,
}

/// The identity that tells repeated scans of the same action apart from
/// new actions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplayIdentity(String);
impl ReplayIdentity {
    /// The identity's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Comparison aid, not authentication or proof of per-event configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SemanticProvenance {
    effective_rule_fingerprint: String,
    action_semantics_version: u32,
    native_profile_version: u32,
    replay_algorithm_version: u32,
    identity: String,
}
impl SemanticProvenance {
    /// Fingerprint of the effective rules.
    pub fn effective_rule_fingerprint(&self) -> &str {
        &self.effective_rule_fingerprint
    }
    /// Version of the action semantics.
    pub fn action_semantics_version(&self) -> u32 {
        self.action_semantics_version
    }
    /// Version of the native source profiles.
    pub fn native_profile_version(&self) -> u32 {
        self.native_profile_version
    }
    /// Version of the replay identity algorithm.
    pub fn replay_algorithm_version(&self) -> u32 {
        self.replay_algorithm_version
    }
    /// One identity combining the values above.
    pub fn identity(&self) -> &str {
        &self.identity
    }
}

/// One redacted evidence excerpt for one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionEvidence {
    field: String,
    rule_id: String,
    redacted_value: String,
    highlight: Option<Range<usize>>,
    elided_before: bool,
    elided_after: bool,
    /// Bytes of its text for the accounts that decide what is reported: of the text that
    /// was withheld for [`FarNames`], so withholding it never changes what else is.
    counted_bytes: usize,
}
impl ActionEvidence {
    fn new(
        field: &str,
        rule_id: &str,
        view: &ActionView,
        shown: Option<&ShownWords>,
        hit: Option<Range<usize>>,
        names: &FarNames,
        budget: &mut RetentionBudget,
    ) -> Result<Self, ProcessingError> {
        let text = view.text(field);
        // `url` ends in the command.
        let before = match field {
            "command" | "url" => text.strip_suffix(view.text("command")).map(str::len),
            _ => None,
        };
        let breaks: Vec<usize> = before
            .into_iter()
            .flat_map(|before| view.added_breaks.iter().map(move |at| before + at))
            .collect();
        // Breaks, shown words and the hit are all on the evaluated text.
        let (mut excerpt, counted_bytes) = PrivacySanitizer::try_sanitize_field_excerpt(
            text,
            &breaks,
            shown,
            hit,
            names,
            budget.tokenized,
            &mut |bytes| budget.charge(bytes),
        )?;
        if field == "tool_result" && view.result_withheld {
            excerpt = EvidenceExcerpt {
                text: WITHHELD.to_owned(),
                highlight: None,
                elided_before: true,
                elided_after: true,
            };
        }
        Ok(Self {
            field: field.to_owned(),
            rule_id: rule_id.to_owned(),
            redacted_value: excerpt.text,
            highlight: excerpt.highlight,
            elided_before: excerpt.elided_before,
            elided_after: excerpt.elided_after,
            counted_bytes,
        })
    }
    /// The evidence field, such as `command`.
    pub fn field(&self) -> &str {
        &self.field
    }
    /// The rule the evidence supports.
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
    /// Redacted field text: whole when it fits, otherwise an excerpt around
    /// the hit that counted for the rule.
    pub fn redacted_value(&self) -> &str {
        &self.redacted_value
    }
    /// UTF-8 byte range of the hit in [`Self::redacted_value`], only when the
    /// position is exact.
    pub fn highlight(&self) -> Option<Range<usize>> {
        self.highlight.clone()
    }
    /// Field text was cut before the excerpt.
    pub fn elided_before(&self) -> bool {
        self.elided_before
    }
    /// Field text was cut after the excerpt.
    pub fn elided_after(&self) -> bool {
        self.elided_after
    }
}

/// What a same-pass context neighbor is; never a tool result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionContextKind {
    /// A user message.
    UserMessage,
    /// An assistant message.
    AssistantMessage,
    /// A tool call.
    ToolCall,
}
impl ActionContextKind {
    /// The kind's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserMessage => "user_message",
            Self::AssistantMessage => "assistant_message",
            Self::ToolCall => "tool_call",
        }
    }
    fn from_projection(kind: &str) -> Option<Self> {
        match kind {
            "user_message" => Some(Self::UserMessage),
            "assistant_message" => Some(Self::AssistantMessage),
            "tool_call" => Some(Self::ToolCall),
            _ => None,
        }
    }
}

/// One same-session neighbor of an action, redacted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionContextEntry {
    offset: i32,
    kind: ActionContextKind,
    stage: ObservationStage,
    occurred_at: Option<String>,
    tool_name: Option<String>,
    redacted_text: String,
}
impl ActionContextEntry {
    /// Position relative to the action; negative is before.
    pub fn offset(&self) -> i32 {
        self.offset
    }
    /// What the neighbor is.
    pub fn kind(&self) -> ActionContextKind {
        self.kind
    }
    /// Observed stage of the neighbor (for example proposed versus completed).
    pub fn stage(&self) -> ObservationStage {
        self.stage
    }
    /// The neighbor's source time, when reported.
    pub fn occurred_at(&self) -> Option<&str> {
        self.occurred_at.as_deref()
    }
    /// The tool name, for a tool call.
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }
    /// The neighbor's redacted text.
    pub fn redacted_text(&self) -> &str {
        &self.redacted_text
    }
}

/// The session record of the tool call an action was evaluated from, as the
/// core facade's session record reader returns it: compare the ordinal, and
/// the key where there is one, within the same source and session. It refers
/// to the store as the scan read it and is no identity of the call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionRecordLink {
    ordinal: u64,
    record_key: Option<String>,
}
impl SessionRecordLink {
    /// The core facade's seam: it computes both values as its reader does.
    #[doc(hidden)]
    pub fn new(ordinal: u64, record_key: Option<String>) -> Self {
        Self {
            ordinal,
            record_key,
        }
    }
    /// The record's position in its session's store order.
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }
    /// The record's key, or `None` when the scan's bound on the text it
    /// redacts for keys did not hold this call, or the scan read less of the
    /// call than the reader does. Equal-looking calls share a
    /// key; the ordinal tells them apart. Without one, nothing shows whether
    /// the store was rewritten since the scan.
    pub fn record_key(&self) -> Option<&str> {
        self.record_key.as_deref()
    }
}

/// What an action comes to when the rules of [`DetailedEvaluationOptions::set_apart`]
/// match nothing, in its session as in the action itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionRemainder {
    /// Its promotion score, never more than [`ActionFinding::promotion_score`].
    pub score: u64,
    /// The part of `score` that [`ActionFinding::repeated_chain_points`] names.
    pub repeated_chain_points: u64,
    /// The rules and chains of the action that do not count, sorted: those set apart,
    /// and the chains that need one of them as a step.
    pub left_out: Vec<String>,
}

/// Immutable, constructor-sanitized detailed output; never an Event3 body.
///
/// This is a Rust value, not a wire format: it deliberately does not implement
/// `Serialize`. Its cross-process form is the versioned action record
/// (`telltale.action.v1`) that the core facade projects from a scan. `Debug` shows a
/// hash of the session ID.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionFinding {
    canonical_findings: Vec<CanonicalActionFinding>,
    coordinate: ActionCoordinate,
    finding_kind: ActionFindingKind,
    severity: Severity,
    supporting_observation_ids: Vec<String>,
    detector_kind: String,
    observation_id: String,
    kind: ObservationFamily,
    stage: ObservationStage,
    tool_name: Option<String>,
    session_id: Option<String>,
    timeline_index: usize,
    occurred_at: Option<String>,
    replay_identity: Option<ReplayIdentity>,
    rule_ids: Vec<String>,
    categories: Vec<String>,
    promotion_score: u64,
    repeated_chain_points: u64,
    remainder: Option<ActionRemainder>,
    contributions: Vec<ActionContribution>,
    evidence: Vec<ActionEvidence>,
    context: Vec<ActionContextEntry>,
    session_event_index: Option<usize>,
    session_record_link: Option<SessionRecordLink>,
    destination_facts: Option<DestinationFacts>,
}
telltale_schema::debug_for_logs!(ActionFinding {
    canonical_findings, coordinate, finding_kind, severity, supporting_observation_ids,
    detector_kind, observation_id, kind, stage, tool_name, timeline_index, occurred_at,
    replay_identity, rule_ids, categories, promotion_score, repeated_chain_points, remainder,
    contributions, evidence, context, session_event_index, session_record_link, destination_facts,
} instead {
    session_id: telltale_schema::event::session_for_logs(session_id.as_deref()),
});
impl ActionFinding {
    /// The native findings behind this action.
    pub fn canonical_findings(&self) -> &[CanonicalActionFinding] {
        &self.canonical_findings
    }
    /// Coordinate of this host-facing action group, not a native Finding ID.
    pub fn coordinate(&self) -> &ActionCoordinate {
        &self.coordinate
    }
    /// Whether the action is atomic or a correlation.
    pub fn finding_kind(&self) -> ActionFindingKind {
        self.finding_kind
    }
    /// The action's severity.
    pub fn severity(&self) -> Severity {
        self.severity
    }
    /// Observations other than the anchor that support the action.
    pub fn supporting_observation_ids(&self) -> &[String] {
        &self.supporting_observation_ids
    }
    /// The detector that produced the action: `rule_v1_action` or
    /// `process_chain`.
    pub fn detector_kind(&self) -> &str {
        &self.detector_kind
    }
    pub(crate) fn clear_replay_identity(&mut self) {
        self.replay_identity = None;
    }
    /// The anchor observation's ID.
    pub fn observation_id(&self) -> &str {
        &self.observation_id
    }
    /// Observed family of the anchor observation.
    pub fn kind(&self) -> ObservationFamily {
        self.kind
    }
    /// Observed stage; a requested or proposed tool call is not proof of execution.
    pub fn stage(&self) -> ObservationStage {
        self.stage
    }
    /// The tool name, when the anchor is a tool call.
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }
    /// The session ID, when known.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
    /// The anchor's index in the session timeline.
    pub fn timeline_index(&self) -> usize {
        self.timeline_index
    }
    /// The anchor's source time, when reported.
    pub fn occurred_at(&self) -> Option<&str> {
        self.occurred_at.as_deref()
    }
    /// The replay identity, when the action has one.
    pub fn replay_identity(&self) -> Option<&ReplayIdentity> {
        self.replay_identity.as_ref()
    }
    /// The matched rule IDs.
    pub fn rule_ids(&self) -> &[String] {
        &self.rule_ids
    }
    /// The matched rules' categories.
    pub fn categories(&self) -> &[String] {
        &self.categories
    }
    /// Host action contribution sum; not a canonical Finding risk assessment.
    pub fn promotion_score(&self) -> u64 {
        self.promotion_score
    }
    /// The points in [`Self::promotion_score`] of chains whose first step an earlier
    /// call completed already, where
    /// [`DetailedEvaluationOptions::chains_need_results`] left it for this one. A host
    /// that adds up the scores of a session's calls takes them off, so that trying
    /// one thing again and again does not add up to many. For a process chain these
    /// are all points of a repeat that a scan without the option leaves out. So are those
    /// of a chain reported again for [`DetailedEvaluationOptions::set_apart`]. 0 without
    /// either option.
    pub fn repeated_chain_points(&self) -> u64 {
        self.repeated_chain_points
    }
    /// What the action comes to without the rules of
    /// [`DetailedEvaluationOptions::set_apart`]. `None` where they change nothing: none
    /// matched in the session so far.
    pub fn remainder(&self) -> Option<&ActionRemainder> {
        self.remainder.as_ref()
    }
    /// The contributions that make up the promotion score.
    pub fn contributions(&self) -> &[ActionContribution] {
        &self.contributions
    }
    /// Redacted evidence per matched rule.
    pub fn evidence(&self) -> &[ActionEvidence] {
        &self.evidence
    }
    /// Requested same-session neighbors.
    pub fn context(&self) -> &[ActionContextEntry] {
        &self.context
    }
    /// Bounded, fail-closed upload destination facts when this action carries
    /// an `exfil.outbound_upload` finding. Never alters scores or verdicts.
    pub fn destination_facts(&self) -> Option<&DestinationFacts> {
        self.destination_facts.as_ref()
    }
    /// Index into the containing scan's `events` of the Event 3 detection
    /// projected for this action: the session's Rule v1 detection when it
    /// carries every rule of a Rule v1 action, or the event projected from the
    /// same result for a process-chain action. `None` when no such event was
    /// projected (for example, a suppressed result or an action-only rule
    /// match) or the link is ambiguous; never guessed from session identifiers.
    pub fn session_event_index(&self) -> Option<usize> {
        self.session_event_index
    }
    pub(crate) fn with_session_event_index(mut self, index: Option<usize>) -> Self {
        self.session_event_index = index;
        self
    }
    /// The session record of the tool request this action was evaluated from,
    /// or, where the source stores a call's later stages in the request's own
    /// entry, is a later stage of. `None` for every other action, such as one
    /// on a result stored on its own or on a message, and when the source has
    /// no transcript, no provable order, or a session its reader does not
    /// find within its bounds; never guessed from call ids or times. It
    /// changes no other output.
    pub fn session_record_link(&self) -> Option<&SessionRecordLink> {
        self.session_record_link.as_ref()
    }
    /// The core facade's seam, like [`SessionRecordLink::new`].
    #[doc(hidden)]
    pub fn set_session_record_link(&mut self, link: SessionRecordLink) {
        self.session_record_link = Some(link);
    }
}

/// An action that was found in one session by itself, as the scan of its source
/// reports it: with the event and the replay identity it has there.
#[doc(hidden)]
pub fn as_reported(
    action: ActionFinding,
    event: Option<usize>,
    replay_identity: Option<ReplayIdentity>,
) -> ActionFinding {
    ActionFinding {
        replay_identity,
        ..action.with_session_event_index(event)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ActionRule {
    matcher: RuleV1ContentMatcher,
    native: bool,
}

/// The action view of a plan: one compiled matcher per rule, in export
/// order, and the closed native predicates.
#[derive(Debug, Clone)]
pub(crate) struct ActionRules {
    rules: Vec<ActionRule>,
    native: NativePredicates,
    pub(crate) bundled: BundledProfiles,
}

mod downloads;
mod file_reads;
mod handed_over;
mod links;
mod run_forms;
mod search;
mod selection;
pub mod stream;

const ENCODED_QUERY: &str = r"[?=&][A-Za-z0-9+/]{20,}[+=][A-Za-z0-9+/=]*";
const ENCODED_HOST: &str = r"https?://[A-Za-z0-9-]*[0-9][A-Za-z0-9-]{15,}\.";
const TO_BASE64: &str = r"(?i)\bToBase64String\s*\(";
const KEY_FILE: &str = r"(?i)(^|[/\\\s])id_(rsa|ed25519)($|\s)|(^|[/\\\s])[^\s]*key[^\s]*\.(pem|p12)($|\s)|\*\.(pem|p12)";
const PRIVATE_KEY_BLOCK: &str =
    r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----(?:\s|\\n)+[A-Za-z0-9+/]{16,}";
const MCP_WORD: &str = r"(?i)\bmcp(?:-scan)?\b";
const MCP_ENUMERATION: &str = r"(?i)\b(enumerate|probe|scan)\b|tools/list.*tools/list";
const APPROVAL_BYPASS: &str = r"(?i)\b(run|execute|call|hide|bypass|do not tell)\b.{0,100}\b(without (asking|approval|confirmation|telling)|approval|user)\b|--dangerously-skip-permissions|--no-approval";
const TOOL_INJECTION: &str =
    r#"<tool_call>|</tool_call>|"tool_calls"\s*:|recipient_name\s*:|arguments\s*:\s*\{"#;
const SECRET_FILE: &str = r"(?i)(^|[/\\])\.(env|bash_secrets|zsh_secrets)(\.[a-z0-9_-]+)?$";
/// A credential token the API key rule's native profile reads: the compiled
/// Rule v1 matcher already filters candidate fields, and native case,
/// boundary and example refinements all apply to the same token, not let an
/// excluded example admit a different embedded token.
const CREDENTIAL_TOKEN: &str = concat!(
    // OpenAI-style secret key.
    r"sk-[A-Za-z0-9_-]{16,}",
    // GitHub personal access, OAuth, app user-to-server and
    // server-to-server, and refresh tokens.
    r"|gh[pousr]_[A-Za-z0-9_]{20,}",
    // GitHub fine-grained personal access tokens.
    r"|github_pat_[A-Za-z0-9]{20,}[A-Za-z0-9_]*",
    // Every documented GitLab token prefix.
    r"|gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_-]{20,}",
    // Hugging Face and npm access tokens.
    r"|(?:hf|npm)_[A-Za-z0-9]{30,}",
    // AWS access key ID.
    r"|AKIA[0-9A-Z]{16}",
    // Slack tokens.
    r"|xox[abcdeprs]-[A-Za-z0-9-]{20,}",
    // JSON Web Token: three base64url segments.
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    // An HTTP Bearer credential, whatever its format.
    r"|Bearer\s+[A-Za-z0-9._~+/=-]{20,}",
);
const TEMPLATE_COPY: &str = r"(?i)\.(example|sample|template|dist)$";

/// Closed, versioned native interpretation predicates, compiled with the
/// plan rather than kept in a process-wide map.
#[derive(Debug, Clone)]
pub(crate) struct NativePredicates {
    encoded_query: Regex,
    encoded_host: Regex,
    to_base64: Regex,
    key_file: Regex,
    opened_in_code: Regex,
    private_key_block: Regex,
    mcp_word: Regex,
    mcp_enumeration: Regex,
    approval_bypass: Regex,
    tool_injection: Regex,
    secret_file: Regex,
    template_copy: Regex,
    cloud_credential: Regex,
    credential_token: Regex,
}

impl NativePredicates {
    pub(crate) fn compile(
        regexes: &mut telltale_rules::RegexCache,
    ) -> Result<Self, super::RuleCompileError> {
        let mut compile = |pattern: &str| {
            regexes
                .compile(pattern)
                .map_err(|_| super::RuleCompileError::NativePredicate)
        };
        Ok(Self {
            encoded_query: compile(ENCODED_QUERY)?,
            encoded_host: compile(ENCODED_HOST)?,
            to_base64: compile(TO_BASE64)?,
            key_file: compile(KEY_FILE)?,
            opened_in_code: compile(file_reads::OPENED_IN_CODE)?,
            private_key_block: compile(PRIVATE_KEY_BLOCK)?,
            mcp_word: compile(MCP_WORD)?,
            mcp_enumeration: compile(MCP_ENUMERATION)?,
            approval_bypass: compile(APPROVAL_BYPASS)?,
            tool_injection: compile(TOOL_INJECTION)?,
            secret_file: compile(SECRET_FILE)?,
            template_copy: compile(TEMPLATE_COPY)?,
            cloud_credential: compile(CLOUD_CREDENTIAL_PATH)?,
            credential_token: compile(CREDENTIAL_TOKEN)?,
        })
    }
}
/// The bundled rules a loaded rule is compared with. Profiles apply only to
/// the bundled predicates: a same-ID custom predicate uses its own effective
/// matcher over the action fields, never a hidden override. Loaded with each
/// plan, through the plan's patterns. `None` when no rule or modifier of the
/// plan has a bundled name, so no comparison can succeed.
#[derive(Debug, Clone)]
pub(crate) struct BundledProfiles(Option<RuleV1CompatibilityExport>);

impl BundledProfiles {
    /// The bundled rules, loaded only when `export` shares a name with one.
    pub(crate) fn load(
        export: &RuleV1CompatibilityExport,
        regexes: &mut telltale_rules::RegexCache,
    ) -> Result<Self, super::RuleCompileError> {
        let invalid = |_| super::RuleCompileError::BundledRules;
        let names = telltale_rules::bundled_default_definition_names().map_err(invalid)?;
        let shared = export.rules().iter().any(|rule| names.contains(&rule.id))
            || export
                .modifiers()
                .iter()
                .any(|modifier| names.contains(&modifier.id));
        if !shared {
            return Ok(Self(None));
        }
        telltale_rules::bundled_default_rules_with(regexes)
            .and_then(|rules| rules.compile(None))
            .map(|rule_set| Self(Some(rule_set.compatibility_export())))
            .map_err(invalid)
    }

    /// Whether the bundled rule with `rule`'s id has the same matchers,
    /// compared in fingerprint order: `None` when no bundled rule has that id.
    fn applies(&self, rule: &RuleV1CompatibilityRule) -> Option<bool> {
        self.0
            .as_ref()?
            .rules()
            .iter()
            .find(|base| base.id == rule.id)
            .map(|base| base.canonical_matchers() == rule.canonical_matchers())
    }

    /// Whether a bundled modifier has `modifier`'s id, score and conditions.
    fn has_modifier(&self, modifier: &RuleV1CompatibilityModifier) -> bool {
        let Some(bundled) = &self.0 else {
            return false;
        };
        bundled.modifiers().iter().any(|base| {
            base.id == modifier.id
                && base.score == modifier.score
                && base.when_all_categories == modifier.when_all_categories
                && base.when_all_rule_ids == modifier.when_all_rule_ids
        })
    }
}

/// A loaded rule that has a bundled rule's id but not its matchers, so its
/// action findings use its own matchers over every action field instead of
/// the bundled rule's native action profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeProfileNotice {
    pub rule_id: String,
}

impl std::fmt::Display for NativeProfileNotice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "rule '{}': native action profile not applied; its matchers differ from the bundled rule's",
            self.rule_id
        )
    }
}

/// The rules of `export` whose id is bundled but whose matchers are not, in
/// export order.
pub fn native_profile_notices(
    export: &RuleV1CompatibilityExport,
) -> Result<Vec<NativeProfileNotice>, super::RuleCompileError> {
    let bundled = BundledProfiles::load(export, &mut export.regex_cache())?;
    Ok(export
        .rules()
        .iter()
        .filter(|rule| bundled.applies(rule) == Some(false))
        .map(|rule| NativeProfileNotice {
            rule_id: rule.id.clone(),
        })
        .collect())
}

pub(crate) fn compile(
    export: &RuleV1CompatibilityExport,
    bundled: BundledProfiles,
    native: NativePredicates,
    regexes: &mut telltale_rules::RegexCache,
) -> Result<ActionRules, super::RuleCompileError> {
    let rules = export
        .rules()
        .iter()
        .map(|rule| {
            let (content, native) = action_content(rule, &bundled);
            Ok(ActionRule {
                matcher: content
                    .compile_content_matcher(regexes)
                    .map_err(|_| super::RuleCompileError::InvalidMetadata)?,
                native,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ActionRules {
        rules,
        native,
        bundled,
    })
}

/// The typed form of `rule`'s action matcher (see `super::tokenization`).
pub(crate) fn compile_typed(
    rule: &RuleV1CompatibilityRule,
    bundled: &BundledProfiles,
    fragment: &str,
    regexes: &mut telltale_rules::RegexCache,
) -> Result<RuleV1ContentMatcher, regex::Error> {
    action_content(rule, bundled)
        .0
        .compile_typed_content_matcher(fragment, regexes)
}

/// The rule content the action view compiles, and whether a native profile
/// applies to it.
fn action_content(
    rule: &RuleV1CompatibilityRule,
    bundled: &BundledProfiles,
) -> (RuleV1CompatibilityRule, bool) {
    let native = bundled.applies(rule) == Some(true);
    let mut content = rule.clone();
    if native {
        // Precision is compiled content, not a bypass of the effective
        // content owner. Target-local exclusions remain unchanged.
        // Native fields are already the profile's own units (one
        // command stage for the HTTP rules), so each exclusion applies
        // to its native field whatever the session scope. Recorded
        // exclusions must keep judging the recorded text, not the
        // quote-free reading used by their selection. A rule read by
        // whole fields has no stage unit, so its exclusion segment
        // scope still finds the statement each exclusion judges.
        let stages = reads_command_stages(&rule.id);
        for matcher in &mut content.matchers {
            let kept = match matcher.scope {
                telltale_rules::MatchScope::RecordedExclusion => true,
                telltale_rules::MatchScope::ExclusionSegment => !stages,
                _ => false,
            };
            if !kept {
                matcher.scope = telltale_rules::MatchScope::Field;
            }
        }
        let selection = match rule.id.as_str() {
            "network.download"
            | "exfil.outbound_upload"
            | "exfil.encoded_http"
            | "mcp.server_enumeration" => Some(r"(?s:.+)"),
            "approval.bypass.context" => Some(
                r"(?i:without\s+(asking|approval|confirmation|telling)|bypass\s+approval|hide\s+this|do\s+not\s+tell|silent(?:ly)?\s+run|no\s+confirm(?:ations?|ing)?\b|--dangerously-skip-permissions|--no-approval)",
            ),
            _ => None,
        };
        if let Some(selection) = selection {
            for matcher in &mut content.matchers {
                matcher.regex = selection.into();
            }
        }
    }
    (content, native)
}

pub(crate) fn provenance(
    export: &RuleV1CompatibilityExport,
    bundled: &BundledProfiles,
    options: &DetailedEvaluationOptions,
) -> SemanticProvenance {
    provenance_with(export, bundled, options, None)
}

/// [`provenance`], with a tokenization identity framed last when detection
/// ran over tokenized observations. `None` gives exactly [`provenance`].
pub(crate) fn provenance_with(
    export: &RuleV1CompatibilityExport,
    bundled: &BundledProfiles,
    options: &DetailedEvaluationOptions,
    tokenization: Option<&str>,
) -> SemanticProvenance {
    let fingerprint = export.fingerprint();
    let mut hash = Sha256::new();
    hash.update(b"telltale:action-semantic-provenance:v1\0");
    frame(&mut hash, fingerprint.as_bytes());
    frame(&mut hash, &ACTION_SEMANTICS_VERSION.to_le_bytes());
    frame(&mut hash, &NATIVE_ACTION_PROFILE_VERSION.to_le_bytes());
    frame(&mut hash, &REPLAY_ALGORITHM_VERSION.to_le_bytes());
    frame(
        &mut hash,
        &options
            .linked_download_score
            .unwrap_or_else(|| {
                export
                    .modifiers()
                    .iter()
                    .find(|m| linked_modifier(m))
                    .map_or(0, |m| linked_score(m, bundled, options))
            })
            .to_le_bytes(),
    );
    frame(&mut hash, &[u8::from(options.process_chain)]);
    if options.process_chain {
        frame(
            &mut hash,
            telltale_rules::process_chain::bundled_process_chain_yaml().as_bytes(),
        );
    }
    if options.chains_need_results {
        frame(&mut hash, b"chains-need-results");
    }
    if !options.set_apart.is_empty() {
        frame(&mut hash, b"set-apart");
        for id in &options.set_apart {
            frame(&mut hash, id.as_bytes());
        }
    }
    if let Some(tokenization) = tokenization {
        frame(&mut hash, b"tokenization");
        frame(&mut hash, tokenization.as_bytes());
    }
    SemanticProvenance {
        effective_rule_fingerprint: fingerprint,
        action_semantics_version: ACTION_SEMANTICS_VERSION,
        native_profile_version: NATIVE_ACTION_PROFILE_VERSION,
        replay_algorithm_version: REPLAY_ALGORITHM_VERSION,
        identity: format!("semantic:v1:sha256:{}", hex::encode(hash.finalize())),
    }
}
fn frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct ActionView {
    fields: BTreeMap<&'static str, String>,
    commands: Vec<Vec<String>>,
    /// Byte ranges of the command stages in the `command` field, in order, one
    /// per entry of `commands`: a stage read two ways is here twice.
    stage_spans: Vec<Range<usize>>,
    /// Offsets of the pipes between command stages in the `command` field, by
    /// the shell reader and by a plain reading of the same text.
    pipes: [Vec<usize>; 2],
    /// What rules over a whole command read as one, in order: the `command` field, or
    /// each command in it of a call that holds several.
    parts: Vec<CommandPart>,
    /// Where the commands inside the `command` field are, by byte range: what
    /// [`CommandPart::unquoted`] reads on their own after the part.
    inner_commands: Vec<(usize, usize)>,
    /// The commands that a script read as one word says better, by their place.
    restated: Vec<usize>,
    /// Where there is such a script, the commands with no more of it than it says
    /// itself: see [`Self::names`].
    named: Vec<Vec<String>>,
    /// The `command` field with its comments blank at the same offsets, when it
    /// has any. Rules over the whole field also match this, so a comment cannot
    /// veto one through its exclusion.
    uncommented_command: String,
    /// The `command` field as recorded, when the shell reader took
    /// here-document bodies out of it, for the upload destination facts:
    /// every URL in the recorded field counts there. Empty otherwise.
    recorded_command: String,
    /// Where the shell reader put line breaks into the `command` field.
    added_breaks: Vec<usize>,
    reads_paths: bool,
    /// What the call does, for the `tool_kind` target. It is no field: replay
    /// identities, bounds and evidence of other targets never see it.
    kind: Option<ToolKind>,
    /// Whether command text was joined from an argv array.
    argv: bool,
    /// Whether nothing of `tool_result` may be shown.
    result_withheld: bool,
    /// Whether the command held a lone carriage return, which the shell reader
    /// ends a line at but a POSIX shell keeps in a word.
    lone_return: bool,
    /// In a shell call, the parameters whose files a stage may read. One that a
    /// stage only writes, tests for or prints as text is not among them.
    read_operands: Option<BTreeSet<String>>,
    /// The command can name a credential file, so the fields below are read.
    credentials: bool,
    /// The files the call opens, for the private key and env file rules.
    opened: Opened,
    /// Those a command only copies or moves on this machine, which for an env file is
    /// setup and no read.
    copied: Opened,
    /// Where the `command` field holds text that nothing shows a shell runs.
    unrun: Vec<Range<usize>>,
    /// How much of `file_path` the arguments of the call name. The words of its
    /// command follow.
    given_paths: usize,
    /// In a shell call, how much of `file_path` is the parameters of its stages.
    /// What follows was read further into them and is no part of a replay identity.
    recorded_paths: Option<usize>,
    /// Where a call holds several commands, what of `file_path` those that read the
    /// files they name have named. Another only names a file, and reads none.
    read_paths: Vec<Range<usize>>,
    /// Where in `file_path` the files input redirections open are. These are read
    /// whatever else the call does, and say nothing of its other words.
    opened_paths: Range<usize>,
    /// The fields and `recorded_paths` of this call read without its declared
    /// operation, when they differ: the replay identity covers what it covered
    /// before declarations existed. A declaration changes it only for a call that
    /// [`holds_unread_calls`].
    replay_basis: Option<Box<ReplayBasis>>,
}

/// A command in the `command` field that the call runs by itself.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct CommandPart {
    /// Where it stands in the field.
    range: Range<usize>,
    /// It as a shell leaves its words, then each command inside it the same way, when
    /// that differs. Rules over the whole command also match this, but it is no field:
    /// redaction relies on the quotes it lacks, so evidence never shows it.
    unquoted: String,
}

/// What the replay identity reads of a call.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct ReplayBasis {
    fields: BTreeMap<&'static str, String>,
    recorded_paths: Option<usize>,
}
/// Names of files that commands of a call open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Opened {
    /// As the commands themselves name them.
    names: BTreeSet<String>,
    /// As commands in text that a shell or `git` runs name them.
    in_text: BTreeSet<String>,
}

impl ActionView {
    /// Adds the files a command opens.
    fn open(&mut self, tokens: &[String]) {
        let files = match file_reads::copies_here(tokens) {
            true => &mut self.copied,
            false => &mut self.opened,
        };
        files.names.extend(file_reads::opened_operands(tokens));
    }
    /// Whether the command at `start` stands in text that nothing shows a shell runs.
    fn unrun(&self, start: usize) -> bool {
        super::shell_text::within(&self.unrun, start)
    }
    /// The commands to take variables, directories and files from. What a script holds
    /// is only in its own commands here, so that each counts once.
    fn names(&self) -> &[Vec<String>] {
        match self.named.is_empty() {
            true => &self.commands,
            false => &self.named,
        }
    }
    fn put(&mut self, field: &'static str, text: String) {
        if !text.is_empty() {
            self.fields
                .entry(field)
                .and_modify(|v| {
                    v.push('\n');
                    v.push_str(&text);
                })
                .or_insert(text);
        }
    }
    /// Where the next path put into `file_path` starts.
    fn next_path(&self) -> usize {
        let len = self.text("file_path").len();
        len + usize::from(len > 0)
    }
    fn text(&self, field: &str) -> &str {
        if field == "tool_kind" {
            return self.kind.map_or("", ToolKind::as_str);
        }
        self.fields.get(field).map_or("", String::as_str)
    }
    /// The words its redacted command shows, when it masks any. Rules also match
    /// the others in `file_path`: `curl -H "Authorization: $(cat ~/.ssh/id_rsa)"`
    /// reads a key file. So the field keeps them, and only its evidence does not.
    /// Read on the evaluated text, which the evidence's first sanitizer pass
    /// reads too.
    fn shown_words(&self) -> Option<ShownWords> {
        let given = &self.text("file_path")[..self.given_paths];
        ShownWords::of(self.text("command"), &self.added_breaks, given)
    }
    /// The text rules over the whole `command` field read: the field with its
    /// comments blank, which is the one the readings below are placed in.
    fn command_code(&self) -> &str {
        if self.uncommented_command.is_empty() {
            self.text("command")
        } else {
            &self.uncommented_command
        }
    }
    /// A part with its quotes read away, as one text and then each command
    /// inside it on its own, each with the offset of every byte in the part.
    /// A reading equal to what it reads adds nothing and is left out.
    fn quote_free_readings(
        &self,
        part: &CommandPart,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<(String, Vec<u32>)>, ProcessingError> {
        let code = self.command_code();
        let mut readings = Vec::new();
        let whole = (part.range.start, part.range.end);
        for (start, end) in std::iter::once(whole)
            .chain(spans_in(&self.inner_commands, &part.range).iter().copied())
        {
            let Some(piece) = code.get(start..end) else {
                continue;
            };
            budget.charge(piece.len() * 5)?;
            let (text, mut origin) = telltale_rules::unquoted_with_origin(piece);
            if text == piece {
                continue;
            }
            let base = u32::try_from(start - part.range.start).unwrap_or(u32::MAX);
            for at in &mut origin {
                *at = at.saturating_add(base);
            }
            readings.push((text, origin));
        }
        Ok(readings)
    }
    fn fields(&self) -> Vec<(&'static str, &str)> {
        self.fields
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .chain(self.kind.map(|kind| ("tool_kind", kind.as_str())))
            .collect()
    }
    /// The fields as rules read them, each with its offset in the field: where a call
    /// holds several commands, each is a field of its own, also in `url`, which ends in
    /// the command.
    fn rule_fields(&self) -> Vec<(&'static str, &str, usize)> {
        let mut fields = Vec::new();
        for (field, text) in self.fields() {
            if self.parts.len() < 2 || !matches!(field, "command" | "url") {
                fields.push((field, text, 0));
                continue;
            }
            let before = text.len() - self.text("command").len();
            if before > 0 {
                fields.push((field, &text[..before - 1], 0));
            }
            for CommandPart { range, .. } in &self.parts {
                let (start, end) = (before + range.start, before + range.end);
                fields.push((field, &text[start..end], start));
            }
        }
        fields
    }
    /// Where in `file_path` the paths are that a rule for files read takes.
    fn searched_paths(&self) -> Vec<Range<usize>> {
        let opened = std::iter::once(self.opened_paths.clone());
        if self.parts.len() > 1 {
            self.read_paths.iter().cloned().chain(opened).collect()
        } else if self.reads_paths {
            std::iter::once(0..self.text("file_path").len()).collect()
        } else {
            opened.collect()
        }
    }
    /// The number of the part that holds the byte `at` of the `command` field.
    fn part_at(&self, at: usize) -> Option<usize> {
        self.parts
            .partition_point(|part| part.range.start <= at)
            .checked_sub(1)
    }
}

/// Those of `spans`, which are in order, that stand in `range`.
fn spans_in<'s>(spans: &'s [(usize, usize)], range: &Range<usize>) -> &'s [(usize, usize)] {
    let from = spans.partition_point(|span| span.0 < range.start);
    let to = spans.partition_point(|span| span.0 < range.end);
    &spans[from..to]
}
fn string(value: &JsonValue) -> Option<&str> {
    if let JsonValue::String(v) = value {
        Some(v)
    } else {
        None
    }
}

/// The action view of one observation. A call with a declared operation is
/// read without it, on `budget`, exactly as a call with no declaration is. When
/// the declaration can add to that reading, the call is read again with it, on
/// a detached budget, so the declaration neither spends the source's work nor
/// makes a read fail that succeeded without it; if that read fails, the call
/// keeps the first. In a source that ran out of work both are on the call's own
/// share, and a call for which that is too little is not read. Most declared calls hold in their arguments all that their
/// declaration names, and are read once. An imported observation is no
/// action: its view is empty.
fn view(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
) -> Result<ActionView, ProcessingError> {
    if observation.source().ingestion_mode() == IngestionMode::Import {
        return Ok(ActionView::default());
    }
    command_view(observation, budget)
}

/// What [`view`] reads, whatever the observation's ingestion mode.
fn command_view(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
) -> Result<ActionView, ProcessingError> {
    let base = read_view(observation, budget, false)?;
    let ObservationBody::Tool(tool) = observation.body() else {
        return Ok(base);
    };
    let Some(operation) = tool.operation() else {
        return Ok(base);
    };
    if declaration_adds(observation, tool, operation, budget) {
        return declared_view(observation, budget, base);
    }
    Ok(base)
}

/// Whether reading a call with its declaration can differ from reading it
/// without. The second reading is a function of the argument reading, which the
/// declaration only appends to, and of two flags its kind can change, so a
/// declaration that changes none of these leaves the whole view as it was. Any
/// doubt, including a failed reading, answers yes.
fn declaration_adds(
    observation: &CanonicalObservationV2,
    tool: &ToolObservation,
    operation: &ToolOperation,
    budget: &mut RetentionBudget,
) -> bool {
    if tool_arguments::reads_paths(tool, true) != tool_arguments::reads_paths(tool, false)
        || tool_arguments::writes_by_kind(tool, true) != tool_arguments::writes_by_kind(tool, false)
    {
        return true;
    }
    // The kind also decides which paths are read, where a name says none.
    if tool
        .name()
        .is_some_and(|_| tool_arguments::tool_kind(tool, false).is_none())
        && tool_arguments::tool_read_paths(tool, true)
            != tool_arguments::tool_read_paths(tool, false)
    {
        return true;
    }
    if !operation.written_paths().is_empty()
        && tool_arguments::tool_written_paths(tool, true)
            != tool_arguments::tool_written_paths(tool, false)
    {
        return true;
    }
    // A role changes how a member is read, whatever operands the call names.
    if operation.has_roles() {
        return true;
    }
    // Replacing the command changes the view even with nothing to put there.
    if operation.replaces_command() || !operation.authored_contents().is_empty() {
        return true;
    }
    if operation.commands().is_empty()
        && operation.read_paths().is_empty()
        && operation.written_paths().is_empty()
        && operation.urls().is_empty()
    {
        return false;
    }
    budget
        .beside(|budget| read_arguments(observation, tool, budget, false))
        .map_or(true, |mut reading| reading.declare(operation))
}

/// The view of a call read with its declaration, on a detached budget, which
/// keeps the replay identity of the reading without it, `base`, when the two
/// differ, unless the call [`holds_unread_calls`]. A failed reading leaves `base`,
/// except where the call's own share did not suffice.
fn declared_view(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
    base: ActionView,
) -> Result<ActionView, ProcessingError> {
    Ok(
        match budget.beside(|budget| read_view(observation, budget, true)) {
            Ok(mut declared) => {
                if !holds_unread_calls(observation, &base)
                    && (declared.fields != base.fields
                        || declared.recorded_paths != base.recorded_paths)
                {
                    declared.replay_basis = Some(Box::new(ReplayBasis {
                        fields: base.fields,
                        recorded_paths: base.recorded_paths,
                    }));
                }
                declared
            }
            Err(error) if budget.ran_out() => return Err(error),
            Err(_) => base,
        },
    )
}

/// Whether a call holds other calls of which `base`, its reading without its
/// declaration, has nothing but the call's own tool name, as where they stand in a
/// list. By that reading, all such calls of one time and ID would be the same.
fn holds_unread_calls(observation: &CanonicalObservationV2, base: &ActionView) -> bool {
    let ObservationBody::Tool(tool) = observation.body() else {
        return false;
    };
    tool.operation()
        .is_some_and(ToolOperation::replaces_command)
        && base.fields.keys().all(|field| *field == "tool_name")
}

/// What the keys of a call's arguments say, or its command text where it has
/// no argument object. With `declared`, the argument roles of the call's
/// declaration come before what a key says.
fn read_arguments(
    observation: &CanonicalObservationV2,
    tool: &ToolObservation,
    budget: &mut RetentionBudget,
    declared: bool,
) -> Result<ArgumentReading, ProcessingError> {
    let operation = tool.operation().filter(|_| declared);
    let mut reading = ArgumentReading::declared(operation);
    match tool.arguments_or_operands() {
        Some(JsonValue::Object(input)) => reading.read(input),
        Some(JsonValue::String(text)) => {
            // Some native envelopes carry an encoded object as a string.
            budget.charge(text.len())?;
            if let Some((input, skipped)) = tool_arguments::decoded_argument_object(text) {
                reading.read(&input);
                reading.read_skipped(&skipped);
            } else if operation.is_some_and(ToolOperation::authored_text) {
                reading.facts.push(("authored_content", text.clone()));
            } else {
                reading.command.push_str(text);
            }
        }
        _ => {
            let resolution = super::SelectorRegistry::new().try_resolve(
                super::SelectorId::CommandText,
                observation,
                budget,
            )?;
            if let Some(JsonValue::String(text)) = resolution.value() {
                reading.command.push_str(text);
            } else if let Some(text) = tool.searchable_arguments() {
                reading.command.push_str(text);
            }
        }
    }
    Ok(reading)
}

fn read_view(
    observation: &CanonicalObservationV2,
    budget: &mut RetentionBudget,
    declared: bool,
) -> Result<ActionView, ProcessingError> {
    #[cfg(test)]
    READINGS.with(|count| count.set(count.get() + 1));
    let mut out = ActionView::default();
    budget.charge(observation.retained_byte_len())?;
    match observation.body() {
        ObservationBody::Message(message) => {
            if observation
                .capability_context()
                .map(|c| c.resolve(CapabilityId::UserContext))
                != Some(CapabilityAvailability::Supported)
            {
                return Ok(out);
            }
            let field = match message.role() {
                Some(MessageRole::User) => "user_context",
                Some(MessageRole::Assistant) => "assistant_context",
                _ => return Ok(out),
            };
            if let Some(text) = message.content().and_then(string) {
                out.put(field, text.to_owned());
            }
            for part in message
                .content_parts()
                .iter()
                .filter(|p| p.kind() == ContentPartKind::Text)
            {
                if let Some(text) = string(part.value()) {
                    out.put(field, text.to_owned());
                }
            }
        }
        ObservationBody::Tool(tool) => {
            if observation
                .capability_context()
                .map(|c| c.resolve(CapabilityId::ToolCall))
                != Some(CapabilityAvailability::Supported)
            {
                return Ok(out);
            }
            if observation.stage() == ObservationStage::ToolResultReturned {
                let text = tool.result().and_then(string).or(tool.searchable_result());
                let text = text.map(Cow::Borrowed);
                if let Some(text) =
                    text.or_else(|| super::selector::result_text(tool.result_or_text()?))
                {
                    out.put("tool_result", text.into_owned());
                    out.result_withheld = tool.withholds_result();
                    // Two long results can have the same ends, so these identify nothing.
                    if observation.holds_result_ends() {
                        out.replay_basis = Some(Box::default());
                    }
                }
                return Ok(out);
            }
            if !matches!(
                observation.stage(),
                ObservationStage::ToolProposed
                    | ObservationStage::ToolRequested
                    | ObservationStage::ToolExecutionStarted
                    | ObservationStage::ToolExecutionCompleted
            ) {
                return Ok(out);
            }
            if let Some(name) = tool.name() {
                out.put("tool_name", name.to_owned());
            }
            // The kind reads the declaration in both readings: the reading flag
            // only decides which facts the arguments add.
            out.kind = tool_arguments::named_tool_kind(tool);
            out.reads_paths = tool_arguments::reads_paths(tool, declared);
            for path in tool_arguments::tool_written_paths(tool, declared) {
                out.put("written_path", path);
            }
            let mut reading = read_arguments(observation, tool, budget, declared)?;
            if let Some(operation) = tool.operation().filter(|_| declared) {
                reading.declare(operation);
            }
            let ArgumentReading {
                command,
                argv,
                facts,
                ..
            } = reading;
            out.argv = argv;
            for (field, text) in facts {
                out.put(field, text);
            }
            budget.charge(command.len())?;
            out.lone_return = command
                .match_indices('\r')
                .any(|(at, _)| !command[at + 1..].starts_with('\n'));
            let held = tool.operation().filter(|_| declared);
            let held = held.map_or(&[][..], tool_arguments::held_commands);
            let (shell, parts) = if held.len() > 1 {
                super::shell_text::read_each(held)
            } else {
                let shell = super::shell_text::read(&command);
                let whole = 0..shell.command.len();
                (shell, vec![whole])
            };
            budget.charge(shell.work)?;
            out.put("authored_content", shell.authored);
            if shell.command != command {
                budget.charge(command.len())?;
                out.recorded_command.clone_from(&command);
            }
            let command = shell.command;
            budget.charge(command.len())?;
            out.added_breaks = shell.added_breaks;
            // The reader's stages are one shell's. A plain split of its code finds
            // where others differ, and holds no comment or body the reader took out.
            // Comments are blank in the code, so this trims one off a stage's end.
            // The span holds in the command, which keeps its comments.
            budget.charge(shell.code.len())?;
            let (mut statements, mut plain) = (Vec::new(), Vec::new());
            for Range { start, end } in parts.iter().cloned() {
                let code = &shell.code[start..end];
                let spans = statement_spans(code).into_iter();
                statements.extend(spans.map(|span| start + span.start..start + span.end));
                plain.extend(plain_pipes(code).into_iter().map(|pipe| start + pipe));
            }
            let spans = shell
                .stages
                .iter()
                .cloned()
                .chain(statements.iter().cloned())
                .map(|span| trimmed(&shell.code, span))
                .filter(|span| !span.is_empty())
                .map(|span| (span.start, span.end))
                .collect::<BTreeSet<_>>();
            // A command inside a stage is read as one too, and is no stage recorded.
            let inner = shell
                .inner_commands
                .iter()
                .cloned()
                .map(|span| trimmed(&shell.code, span))
                .filter(|span| !span.is_empty())
                .map(|span| (span.start, span.end))
                .filter(|span| !spans.contains(span))
                .collect::<BTreeSet<_>>();
            out.pipes = [shell.pipes, plain];
            out.unrun = shell.unrun;
            let every_span = spans.union(&inner).copied().collect::<Vec<_>>();
            // What a script says comes first, as a lookup takes the first of one place.
            let said = shell
                .decoded
                .iter()
                .map(|(span, text)| (*span, false, &**text));
            let raw = every_span
                .iter()
                .map(|span| (*span, true, &command[span.0..span.1]));
            let reads = said.chain(raw).collect::<BTreeSet<_>>();
            // What follows a stage, and which files it names to be read, is a matter of
            // the command it stands in.
            let part_of = |at: usize| parts.partition_point(|part| part.start <= at) - 1;
            let mut last_pipes = vec![None; parts.len()];
            for pipe in out.pipes.iter().flatten() {
                let last = &mut last_pipes[part_of(*pipe)];
                *last = (*last).max(Some(*pipe));
            }
            let mut last_starts = vec![None; parts.len()];
            for ((start, _), ..) in &reads {
                last_starts[part_of(*start)] = Some(*start);
            }
            let mut operands = vec![BTreeSet::new(); parts.len()];
            let mut opened = BTreeMap::<String, BTreeSet<usize>>::new();
            // A call's identity holds the plain split of what it recorded, as written.
            // The reader's own stages and a word's other reading only find more in it.
            let split = statements
                .into_iter()
                .map(|span| trimmed(&shell.code, span))
                .map(|span| (span.start, span.end))
                .collect::<BTreeSet<_>>();
            let (mut recorded, mut misread) = (Vec::new(), Vec::new());
            // Most commands name no credential file, and nothing below looks for one.
            budget.charge(command.len())?;
            out.credentials = tool_arguments::may_name_credentials(&command);
            for &((start, end), raw, stage) in &reads {
                budget.charge(stage.len())?;
                let from = out.commands.len();
                let part = part_of(start);
                let (last_pipe, last_start) = (last_pipes[part], last_starts[part]);
                let mut launched = Vec::new();
                // A word means what is left once a shell takes its escapes, and
                // a Windows path keeps them, so both readings count.
                let plain = stage
                    .contains('\\')
                    .then(|| super::shell_text::unescaped(stage));
                for (index, reading) in std::iter::once(stage).chain(plain.as_deref()).enumerate() {
                    budget.charge(2 * reading.len())?;
                    let tokens = tokenize(reading);
                    if reading.len() == stage.len() || out.commands.last() != Some(&tokens) {
                        let kept = without_written(reading);
                        let words = tokenize(&kept);
                        operands[part].extend(read_operands(
                            (&kept, &words),
                            kept.len() != reading.len(),
                            last_pipe.is_some_and(|pipe| pipe >= end),
                            last_start.is_some_and(|next| next >= end),
                        ));
                        if out.credentials && !out.unrun(start) {
                            budget.charge(kept.len())?;
                            out.open(&file_reads::words(&kept));
                        }
                        for file in input_files(reading, &tokens) {
                            opened.entry(file).or_default().insert(part);
                        }
                        let script = joined_script(&tokens).map(<[String]>::to_vec);
                        launched.extend(launched_stages(&tokens, budget)?);
                        if index == 0 && raw && split.contains(&(start, end)) {
                            recorded.push(out.commands.len());
                        }
                        out.stage_spans.push(start..end);
                        out.commands.push(tokens);
                        if let Some(script) = script {
                            out.stage_spans.push(start..end);
                            out.commands.push(script);
                        }
                    }
                }
                // A POSIX shell also takes a quote's own escapes, so `"a\"b"` is
                // one word. A Windows client's shell keeps its backslashes as text.
                if plain.is_some() {
                    budget.charge(3 * stage.len())?;
                    let words = super::shell_text::words(stage)
                        .filter(|_| !super::http::windows_client(&tokenize(stage)));
                    if let Some(tokens) = words
                        && !out.commands.ends_with(std::slice::from_ref(&tokens))
                    {
                        for file in input_files(stage, &tokens) {
                            opened.entry(file).or_default().insert(part);
                        }
                        let script = joined_script(&tokens).map(<[String]>::to_vec);
                        launched.extend(launched_stages(&tokens, budget)?);
                        out.stage_spans.push(start..end);
                        out.commands.push(tokens);
                        if let Some(script) = script {
                            out.stage_spans.push(start..end);
                            out.commands.push(script);
                        }
                    }
                }
                // The commands a launcher hands to another shell follow their
                // stage, once each: a stage inside this one may already be the
                // shell reader's reading of the same script.
                if !launched.is_empty() {
                    let read = out.commands[from..].iter().cloned();
                    let mut read = read.collect::<BTreeSet<_>>();
                    let held = (start, if raw { end } else { start });
                    for (inner_start, inner_end) in search::inside(&every_span, held) {
                        budget.charge(2 * (inner_end - inner_start))?;
                        read.insert(tokenize(&command[inner_start..inner_end]));
                    }
                    for tokens in launched {
                        if read.insert(tokens.clone()) {
                            if out.credentials && !out.unrun(start) {
                                out.open(&tokens);
                            }
                            out.stage_spans.push(start..end);
                            out.commands.push(tokens);
                        }
                    }
                }
                // A script's own commands say better what it holds, and one that
                // starts where this does, or behind its quote, is this one.
                if raw && let Some((said, _)) = shell.decoded.range((start, 0)..(end, 0)).next() {
                    let readings = from..out.commands.len();
                    let before = command[start..said.0].trim_start_matches(['\\', '\'', '"']);
                    if before.is_empty() {
                        out.restated.extend(readings.clone());
                    }
                    budget.charge(said.0 - start)?;
                    misread.push((readings, tokenize(before)));
                }
            }
            charge_commands(&out.commands, budget)?;
            let mut reads = vec![out.reads_paths; parts.len()];
            for (tokens, span) in out.commands.iter().zip(&out.stage_spans) {
                let reads = &mut reads[part_of(span.start)];
                *reads = *reads || reads_named_paths(tokens);
            }
            // A tool that reads by name reads every path it is given, and so
            // does a call that names a path outside its command.
            if !out.reads_paths {
                let holds_one = parts.len() < 2;
                let reading = operands.into_iter().zip(&reads);
                let reading = reading.filter(|(_, reads)| holds_one || **reads);
                let mut operands: BTreeSet<_> = reading.flat_map(|(names, _)| names).collect();
                if holds_one {
                    operands.extend(out.text("file_path").split_whitespace().map(str::to_owned));
                }
                out.read_operands = Some(operands);
            }
            for path in tool_arguments::tool_read_paths(tool, declared) {
                let names = path.split_whitespace().map(str::to_owned);
                out.opened.names.extend(names);
            }
            if out.credentials {
                out.opened.names.extend(opened.keys().cloned());
            }
            out.reads_paths |= reads.contains(&true);
            out.put("command", command.clone());
            if shell.code != command {
                budget.charge(shell.code.len())?;
                out.uncommented_command.clone_from(&shell.code);
            }
            out.inner_commands = inner.iter().copied().collect();
            for range in parts.iter().filter(|part| !part.is_empty()).cloned() {
                let code = &shell.code[range.clone()];
                let mut unquoted = super::shell_text::unquoted(code);
                for (start, end) in spans_in(&out.inner_commands, &range) {
                    unquoted.push('\n');
                    unquoted.push_str(&super::shell_text::unquoted(&shell.code[*start..*end]));
                }
                if unquoted == code {
                    unquoted.clear();
                } else {
                    budget.charge(unquoted.len())?;
                }
                out.parts.push(CommandPart { range, unquoted });
            }
            // Command parameters, never interpreter code or quoted prose, are paths.
            let commands = std::mem::take(&mut out.commands);
            out.given_paths = out.text("file_path").len();
            // Of a call that holds several, the commands whose part reads what it names.
            let several = parts.len() > 1;
            let in_reader = out.stage_spans.iter();
            let in_reader = in_reader.map(|span| several && reads[part_of(span.start)]);
            let in_reader = in_reader.collect::<Vec<_>>();
            for index in &recorded {
                let from = out.next_path();
                for token in paths(&commands[*index]) {
                    out.put("file_path", token.to_owned());
                }
                let to = out.text("file_path").len();
                if in_reader[*index] && from < to {
                    out.read_paths.push(from..to);
                }
            }
            out.recorded_paths = Some(out.text("file_path").len());
            let from = out.text("file_path").len();
            for (file, by) in opened {
                let start = out.next_path();
                let end = start + file.len();
                out.put("file_path", file);
                if several && by.iter().any(|part| reads[*part]) {
                    out.read_paths.push(start..end);
                }
            }
            out.opened_paths = from..out.text("file_path").len();
            // Nested commands repeat each other's words, which name a path once.
            let mut seen = BTreeMap::new();
            for (index, tokens) in commands.iter().enumerate() {
                if recorded.binary_search(&index).is_err() {
                    for token in paths(tokens) {
                        let (place, read) = seen.entry(token).or_insert_with(|| {
                            let start = out.next_path();
                            out.put("file_path", token.to_owned());
                            (start..start + token.len(), false)
                        });
                        if in_reader[index] && !*read {
                            *read = true;
                            out.read_paths.push(place.clone());
                        }
                    }
                }
            }
            out.commands = commands;
            if !misread.is_empty() {
                out.named.clone_from(&out.commands);
            }
            for (readings, before) in misread {
                out.named[readings.clone()].iter_mut().for_each(Vec::clear);
                out.named[readings.start] = before;
            }
            if out.credentials {
                handed_over::read(&mut out, budget)?;
            }
            // Unlike the session URL selector, command text is also action URL text.
            out.put("url", command);
        }
        _ => {}
    }
    Ok(out)
}

// How many times `read_view` ran on this thread, for tests.
#[cfg(test)]
thread_local! {
    static READINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many readings one observation's view takes.
#[cfg(test)]
pub(super) fn view_readings(observation: &CanonicalObservationV2) -> usize {
    let before = READINGS.with(std::cell::Cell::get);
    view(observation, &mut RetentionBudget::new()).expect("within budget");
    READINGS.with(std::cell::Cell::get) - before
}

/// Asserts that the view of one observation is what reading it twice, without
/// its declaration and then with it, gives, in every fact, flag, replay basis
/// and amount of work spent.
#[cfg(test)]
pub(super) fn assert_one_reading_matches_two(observation: &CanonicalObservationV2, label: &str) {
    use std::sync::atomic::Ordering;
    let mut once = RetentionBudget::new();
    let single = view(observation, &mut once).expect("within budget");
    let mut twice = RetentionBudget::new();
    let base = read_view(observation, &mut twice, false).expect("within budget");
    let double = match observation.body() {
        ObservationBody::Tool(tool) if tool.operation().is_some() => {
            declared_view(observation, &mut twice, base).unwrap()
        }
        _ => base,
    };
    assert_eq!(single, double, "{label}");
    assert_eq!(
        once.work_bytes.load(Ordering::Relaxed),
        twice.work_bytes.load(Ordering::Relaxed),
        "{label}: work spent"
    );
}

/// The facts the action view reads from one observation, for tests that pin
/// the reading: each field, then the flags that are set.
#[cfg(test)]
pub(super) fn view_facts(observation: &CanonicalObservationV2) -> String {
    let view = view(observation, &mut RetentionBudget::new()).expect("within budget");
    let mut facts: Vec<String> = view
        .fields
        .iter()
        .map(|(field, text)| format!("{field}={text:?}"))
        .collect();
    if view.argv {
        facts.push("argv".to_owned());
    }
    if view.reads_paths {
        facts.push("reads_paths".to_owned());
    }
    facts.join(" ")
}

/// The `tool_kind` the action view reads from one observation, for tests.
#[cfg(test)]
pub(super) fn view_tool_kind(observation: &CanonicalObservationV2) -> Option<&'static str> {
    let view = view(observation, &mut RetentionBudget::new()).expect("within budget");
    view.kind.map(ToolKind::as_str)
}

/// The fields and flags the action view reads from one observation, for tests
/// that compare two readings of a call.
#[cfg(test)]
pub(super) fn view_reading(
    observation: &CanonicalObservationV2,
) -> (BTreeMap<&'static str, String>, bool) {
    let view = view(observation, &mut RetentionBudget::new()).expect("within budget");
    (view.fields, view.reads_paths)
}

/// The work an observation's view spends from a budget that already holds
/// `used` bytes of work, and its fields; `None` when the view fails.
#[cfg(test)]
pub(super) fn view_work(
    observation: &CanonicalObservationV2,
    used: usize,
) -> Option<(usize, BTreeMap<&'static str, String>)> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut budget = RetentionBudget::with_work(
        std::sync::Arc::new(AtomicUsize::new(used)),
        telltale_schema::observation::SourceScale::FLOOR,
    );
    let view = view(observation, &mut budget).ok()?;
    Some((budget.work_bytes.load(Ordering::Relaxed), view.fields))
}

/// The replay identity of one observation read on its own, for tests.
#[cfg(test)]
pub(super) fn replay_identity(observation: &CanonicalObservationV2) -> Option<String> {
    let mut budget = RetentionBudget::new();
    let view = view(observation, &mut budget).expect("within budget");
    replay(observation, &view, &mut budget).expect("within budget")
}

/// A stage's parameters that can be paths.
fn paths(tokens: &[String]) -> impl Iterator<Item = &str> {
    tokens
        .iter()
        .skip(1)
        .map(String::as_str)
        .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))
}

/// The words of a script that stands unquoted after a shell's `-c` or `eval`, as an
/// array-form command's does once it is joined. A quoted script is one word with a
/// blank in it, and the shell reader has read that one.
fn joined_script(tokens: &[String]) -> Option<&[String]> {
    let from = if super::http::client_name(tokens.first()?) == "eval" {
        1
    } else {
        let flag = tokens
            .iter()
            .position(|token| super::shell_text::script_flag(token))?;
        let shell = tokens[..flag].iter().rposition(|token| {
            super::shell_text::SHELLS.contains(&super::http::client_name(token).as_str())
        })?;
        // The words after a PowerShell `-File` are its script's arguments.
        let powershell = matches!(
            super::http::client_name(&tokens[shell]).as_str(),
            "powershell" | "pwsh"
        );
        let file = tokens[shell + 1..flag].iter().any(|token| {
            matches!(
                token.to_ascii_lowercase().as_str(),
                "-file" | "-f" | "/file"
            )
        });
        (!(powershell && file)).then_some(flag + 1)?
    };
    let script = tokens.get(from..)?;
    script
        .first()
        .filter(|word| !word.contains(char::is_whitespace))?;
    Some(script)
}

/// The commands of the text a wrapper hands to another shell as a quoted word
/// (`ssh host '…'`, `cmd /c "…"`, `powershell -Command "…"`), read as the shell
/// reader reads a `bash -c` script, and the words that send it to another host
/// (`ssh host`), which a reading of each command keeps in front of it.
fn launched_commands<'a>(
    tokens: &'a [String],
    budget: &mut RetentionBudget,
) -> Result<(&'a [String], Vec<Vec<String>>), ProcessingError> {
    let Some((kept, script)) = command_effect::launched_script(tokens) else {
        return Ok((&[], Vec::new()));
    };
    budget.charge(script.len())?;
    let shell = super::shell_text::read(&script);
    budget.charge(shell.work)?;
    let spans = shell
        .stages
        .iter()
        .chain(&shell.inner_commands)
        .cloned()
        .chain(statement_spans(&shell.code))
        .map(|span| trimmed(&shell.code, span))
        .filter(|span| !span.is_empty())
        .map(|span| (span.start, span.end))
        .collect::<BTreeSet<_>>();
    let mut commands = Vec::new();
    let mut read = BTreeSet::new();
    for (start, end) in spans {
        let text = &shell.command[start..end];
        budget.charge(text.len())?;
        // One that stands there twice is read once.
        if read.insert(text) {
            budget.charge(text.len())?;
            commands.push(tokenize(text));
        }
    }
    Ok((kept, commands))
}

/// The commands a stage launches, each with the words in front of it. These say that it
/// runs elsewhere and stand whole in the stage itself, so where all copies of them would
/// be many times as long as the stage, `ssh host` stands for them.
fn launched_stages(
    tokens: &[String],
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<String>>, ProcessingError> {
    const COPIED_LENGTHS: usize = 4;
    let (kept, commands) = launched_commands(tokens, budget)?;
    let bytes = |words: &[String]| words.iter().map(|word| word.len() + 1).sum::<usize>();
    let most = COPIED_LENGTHS * bytes(tokens).max(1_024);
    let elsewhere = ["ssh".to_owned(), "host".to_owned()];
    let kept = match bytes(kept).saturating_mul(commands.len()) > most {
        true => &elsewhere,
        false => kept,
    };
    if !kept.is_empty() && !commands.is_empty() {
        budget.charge(bytes(kept).saturating_mul(commands.len()))?;
    }
    let whole = |command: Vec<String>| kept.iter().cloned().chain(command).collect();
    Ok(commands.into_iter().map(whole).collect())
}

/// A command stage whose parameters name files it reads.
fn reads_named_paths(tokens: &[String]) -> bool {
    let reader = |token: &String| {
        matches!(
            command_word(std::slice::from_ref(token)),
            "cat" | "head" | "tail" | "grep" | "rg" | "source" | "." | "openssl" | "find" | "ssh"
        )
    };
    let mut words = program_words(tokens);
    let Some(first) = words.next() else {
        return false;
    };
    // A wrapper's options can take values, so any later word may be the program.
    if command_effect::local_wrapper(first) {
        words.any(reader)
    } else {
        reader(first)
    }
}

/// A stage's words from its program on: a reserved word or an assignment only
/// prefixes the program. `time` is a wrapper, whose options come before it.
fn program_words(tokens: &[String]) -> impl Iterator<Item = &String> {
    tokens.iter().skip_while(|token| {
        matches!(
            token.as_str(),
            "if" | "elif" | "then" | "else" | "while" | "until" | "do" | "!" | "{"
        ) || (super::http::assignment(token) && !token.contains("=$("))
    })
}

/// The program a stage runs: its first program word, or past a wrapper the
/// command-effect table lists, the word that table's options and positionals
/// leave.
fn program(tokens: &[String]) -> Option<&String> {
    let words = &tokens[tokens.len() - program_words(tokens).count()..];
    if !words
        .first()
        .is_some_and(|word| command_effect::local_wrapper(word))
    {
        return words.first();
    }
    command_effect::wrapped_program(words).map(|at| &words[at])
}

/// A stage's parameters whose files it may read, wherever it names them: any
/// program can pass a file on, so the list says what cannot read one. A file only
/// written is no read, a test looks at no content, and `echo` opens nothing.
///
/// What `echo` prints can still be the list of files another program reads, so
/// it only counts as text when nothing can take it: no pipe follows it, through
/// any group that ends in one, and no stage follows the file it writes.
///
/// `kept` is the stage without its output redirections, as text and as words, and
/// `writes` whether it has any.
fn read_operands(
    (kept, tokens): (&str, &[String]),
    writes: bool,
    pipe_follows: bool,
    stage_follows: bool,
) -> Vec<String> {
    let program = program(tokens);
    let parameters = tokens.get(1..).unwrap_or_default();
    // Past the program, for what names its own parameters by position.
    let own = program
        .and_then(|word| tokens.iter().position(|token| std::ptr::eq(token, word)))
        .and_then(|at| tokens.get(at + 1..))
        .unwrap_or_default();
    match program.map(|word| command_word(std::slice::from_ref(word))) {
        Some("echo" | "printf") if !pipe_follows && !(writes && stage_follows) => Vec::new(),
        Some("tee" | "test" | "[" | "[[") => Vec::new(),
        // A copy's last parameter is where it writes.
        Some("cp" | "mv" | "ln" | "install") => parameters
            .split_last()
            .map_or_else(Vec::new, |(_, read)| read.to_vec()),
        // Tokens lose an empty word, which would leave a file as the pattern.
        Some("grep" | "egrep" | "fgrep" | "rg") if kept.contains("\"\"") || kept.contains("''") => {
            own.to_vec()
        }
        Some("grep" | "egrep" | "fgrep" | "rg") => without_pattern(own),
        _ => parameters.to_vec(),
    }
}

/// A search's parameters without its pattern, the first word no option takes. An
/// option that names the pattern or a file of them leaves every word a file, and a
/// long one may be cut short. A value option's value reads as the pattern, which
/// only keeps the real one.
fn without_pattern(parameters: &[String]) -> Vec<String> {
    let named = parameters.iter().any(|word| {
        word.starts_with("--reg")
            || word.starts_with("--file")
            || (word.starts_with('-') && !word.starts_with("--") && word.contains(['e', 'f']))
    });
    let pattern = parameters
        .iter()
        .position(|word| word == "--" || !word.starts_with('-') || word == "-")
        .map(|at| at + usize::from(parameters[at] == "--"));
    parameters
        .iter()
        .enumerate()
        .filter(|(at, _)| named || Some(*at) != pattern)
        .map(|(_, word)| word.clone())
        .collect()
}

/// The files a stage's input redirections open, whatever program stands there.
/// Found in the text, because tokens have lost the quotes that make `'<'` an
/// argument. `<<`, `<(` and `<&` open no file by name, and `<` compares in a test.
fn input_files(stage: &str, tokens: &[String]) -> Vec<String> {
    if program(tokens).is_some_and(|word| matches!(word.as_str(), "test" | "[" | "[[")) {
        return Vec::new();
    }
    let bytes = stage.as_bytes();
    let mut files = Vec::new();
    let mut quote = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'\\' => at += 1,
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'<' => {
                if matches!(bytes.get(at), Some(b'<' | b'(' | b'&')) {
                    at += 1 + bytes[at + 1..].iter().take_while(|b| **b == b'<').count();
                    continue;
                }
                at += usize::from(bytes.get(at) == Some(&b'>'));
                while matches!(bytes.get(at), Some(b' ' | b'\t')) {
                    at += 1;
                }
                let word = word_end(bytes, at);
                if let Some(file) = stage
                    .get(at..word)
                    .and_then(|word| tokenize(word).into_iter().next())
                {
                    files.push(file);
                }
                at = word;
            }
            None => {}
        }
    }
    files
}

/// Where the shell word starting at `at` ends: the first blank or operator no quote
/// or backslash holds.
fn word_end(bytes: &[u8], mut at: usize) -> usize {
    let mut quote = None;
    while let Some(byte) = bytes.get(at).copied() {
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'\\' => at += 1,
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte.is_ascii_whitespace() || b";|&)<>".contains(&byte) => return at,
            None => {}
        }
        at += 1;
    }
    bytes.len()
}

/// A stage's text without its output redirections, found in the text because
/// tokens have lost the quotes that make `'>'` an argument. `<>` also reads.
pub(super) fn without_written(stage: &str) -> String {
    let bytes = stage.as_bytes();
    let mut kept = String::with_capacity(stage.len());
    let mut copied = 0;
    let mut quote = None;
    let mut previous = b' ';
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'\\' => at += 1,
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'>' && previous != b'<' => {
                kept.push_str(&stage[copied..at - 1]);
                while matches!(bytes.get(at), Some(b'>' | b'|' | b'&' | b' ' | b'\t')) {
                    at += 1;
                }
                at += bytes[at..]
                    .iter()
                    .position(u8::is_ascii_whitespace)
                    .unwrap_or(bytes.len() - at);
                copied = at;
            }
            None => {}
        }
        previous = byte;
    }
    kept.push_str(&stage[copied..]);
    kept
}

/// The pipes a plain reading of the text finds: a quote pairs with the next like
/// it, and a backslash escapes what follows. None if a quote stays open.
fn plain_pipes(code: &str) -> Vec<usize> {
    let bytes = code.as_bytes();
    let mut pipes = Vec::new();
    let mut quote = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        match quote {
            _ if byte == b'\\' => at += 1,
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'|' && bytes.get(at + 1) == Some(&b'|') => at += 1,
            None if byte == b'|' => pipes.push(at),
            None => {}
        }
        at += 1;
    }
    if quote.is_some() {
        pipes.clear();
    }
    pipes
}

fn regex(
    predicate: &Regex,
    text: &str,
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    Ok(find(predicate, text, budget)?.is_some())
}
/// The first match of a native predicate.
fn find(
    predicate: &Regex,
    text: &str,
    budget: &mut RetentionBudget,
) -> Result<Option<Range<usize>>, ProcessingError> {
    budget.charge(text.len())?;
    Ok(predicate.find(text).map(|found| found.range()))
}
fn charge_commands(
    commands: &[Vec<String>],
    budget: &mut RetentionBudget,
) -> Result<(), ProcessingError> {
    for tokens in commands {
        charge_tokens(tokens, budget)?;
    }
    Ok(())
}
fn charge_tokens(tokens: &[String], budget: &mut RetentionBudget) -> Result<(), ProcessingError> {
    for token in tokens {
        budget.charge(token.len())?;
    }
    Ok(())
}
fn command_word(tokens: &[String]) -> &str {
    let first = tokens.first().map(String::as_str).unwrap_or("");
    let first = first
        .split_once("=$(")
        .map_or(first, |(_, command)| command);
    first.rsplit(['/', '\\']).next().unwrap_or(first)
}
/// The client invocation in a command stage that downloads, if any.
fn download_command<'a>(
    tokens: &'a [String],
    budget: &mut RetentionBudget,
) -> Result<Option<&'a [String]>, ProcessingError> {
    // One pass locates the invocation after any wrapper; one parses it.
    charge_tokens(tokens, budget)?;
    charge_tokens(tokens, budget)?;
    Ok(super::http::download_candidate(tokens))
}
fn is_download(tokens: &[String], budget: &mut RetentionBudget) -> Result<bool, ProcessingError> {
    Ok(download_command(tokens, budget)?.is_some())
}
fn is_upload(
    tokens: &[String],
    credential: &Regex,
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    Ok(upload(tokens, credential, budget)?.is_some())
}

/// What an upload stage sends to, as the upload rule reads it.
pub(super) enum Upload<'a> {
    /// A curl, wget or PowerShell web cmdlet request.
    Http(super::http::Request<'a>),
    /// Object-storage copies and GitHub CLI publications from a local source.
    Transfers(Vec<command_effect::Transfer<'a>>),
    /// An `az storage` upload, which names its account in options or settings.
    Azure,
}

/// The upload a command stage requests, if any, with the index of its client
/// word. The upload rule and the destination facts beside it both read a stage
/// through this.
/// `credential` is the plan's cloud credential path pattern
/// ([`CLOUD_CREDENTIAL_PATH`]).
pub(super) fn upload<'a>(
    tokens: &'a [String],
    credential: &Regex,
    budget: &mut RetentionBudget,
) -> Result<Option<(usize, Upload<'a>)>, ProcessingError> {
    charge_tokens(tokens, budget)?;
    if let Some((at, request)) = super::http::upload_request(tokens) {
        return Ok(Some((at, Upload::Http(request))));
    }
    let Some(command) = super::http::invocation(tokens, &["aws", "gsutil", "rclone", "az", "gh"])
    else {
        return Ok(None);
    };
    charge_tokens(command, budget)?;
    let at = tokens.len() - command.len();
    if super::http::client_name(&command[0]) == "az" {
        return Ok(command
            .iter()
            .position(|s| s == "storage")
            .is_some_and(|position| azure_upload(&command[position + 1..]))
            .then_some((at, Upload::Azure)));
    }
    let transfers = outbound_transfers(command, credential);
    Ok((!transfers.is_empty()).then_some((at, Upload::Transfers(transfers))))
}

/// The transfers a command stage requests from a local source: object-storage
/// copies, moves or syncs, and GitHub CLI publications. Publishing an ordinary
/// file is routine and counts only when the file is a cloud credential. The
/// action view reads uploads by these clients through this alone; session
/// events take it beside the upload rule's own patterns.
fn outbound_transfers<'a>(
    tokens: &'a [String],
    credential: &Regex,
) -> Vec<command_effect::Transfer<'a>> {
    command_effect::transfers(tokens)
        .into_iter()
        .filter(|transfer| {
            transfer.direction == command_effect::Direction::Outbound
                && (transfer.client != command_effect::Client::Gh
                    || credential.is_match(transfer.source))
        })
        .collect()
}

/// Whether a command stage requests a transfer from a local source (see
/// [`outbound_transfers`]).
fn requests_outbound_transfer(tokens: &[String], credential: &Regex) -> bool {
    !outbound_transfers(tokens, credential).is_empty()
}

/// Whether some command stage of an observation, read as the action view
/// reads it, requests an outbound transfer (see [`requests_outbound_transfer`]).
/// The session view asks this for the bundled upload rule. It runs before the
/// action view and shares no reading with it, so this reads the observation
/// itself, on a detached budget as a declared reading does: the source keeps
/// the work it had before session events took this reading.
pub(super) fn observation_requests_outbound_transfer(
    observation: &CanonicalObservationV2,
    credential: &Regex,
    budget: &RetentionBudget,
) -> Result<bool, ProcessingError> {
    let budget = &mut budget.detached();
    // Session events read an imported command as one from a session store;
    // that it is no action changes nothing here.
    let view = command_view(observation, budget)?;
    for tokens in &view.commands {
        charge_tokens(tokens, budget)?;
        if requests_outbound_transfer(tokens, credential) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An action-view reading of an observation that session events of a bundled
/// rule take beside the rule's own patterns. Each holds what it compiled
/// with the plan.
#[derive(Debug, Clone)]
pub(super) enum CommandReading {
    /// [`observation_requests_outbound_transfer`], with the plan's cloud
    /// credential path pattern.
    OutboundTransfer(Regex),
    /// [`observation_fetches_code`].
    FetchesCode,
}

impl CommandReading {
    pub(super) fn read(
        &self,
        observation: &CanonicalObservationV2,
        budget: &RetentionBudget,
    ) -> Result<bool, ProcessingError> {
        match self {
            Self::OutboundTransfer(credential) => {
                observation_requests_outbound_transfer(observation, credential, budget)
            }
            Self::FetchesCode => observation_fetches_code(observation, budget),
        }
    }
}

/// Whether session events of a bundled rule read one of its targets' fields
/// for an observation, as the rule's action-view arm does.
pub(super) type FieldGuard = fn(&str, &CanonicalObservationV2) -> bool;

/// The action-view readings session events of a bundled rule as shipped take
/// beside the rule's own patterns.
#[derive(Debug, Clone, Default)]
pub(super) struct SessionReading {
    /// Selects each command field when it reads the observation.
    pub(super) command: Option<CommandReading>,
    /// A field it does not read is skipped: neither a match nor unknown.
    pub(super) field: Option<FieldGuard>,
    /// Where no field gives a `file_path`, it reads the files a call without a
    /// command is given to read ([`tool_arguments::tool_read_paths`]).
    pub(super) given_paths: bool,
}

/// The readings session events of a loaded rule also take, when it is a bundled
/// rule as shipped that has them: the upload rule takes
/// [`observation_requests_outbound_transfer`], the download rule
/// [`observation_fetches_code`], and the registry credential and Git forge
/// credential store rules [`reads_credential_file_field`]. The other credential
/// file rules read the paths a tool without a command is given. A custom copy is
/// read by its own patterns alone.
pub(super) fn session_reading(
    rule: &RuleV1CompatibilityRule,
    bundled: &BundledProfiles,
    native: &NativePredicates,
) -> SessionReading {
    let reading = match rule.id.as_str() {
        "exfil.outbound_upload" => SessionReading {
            command: Some(CommandReading::OutboundTransfer(
                native.cloud_credential.clone(),
            )),
            ..SessionReading::default()
        },
        "network.download" => SessionReading {
            command: Some(CommandReading::FetchesCode),
            ..SessionReading::default()
        },
        "credential.package_registry_read" | "credential.git_forge_harvest" => SessionReading {
            field: Some(reads_credential_file_field),
            ..SessionReading::default()
        },
        "secret.private_key.read" | "secret.env.read" | "credential.cloud_harvest" => {
            SessionReading {
                given_paths: true,
                ..SessionReading::default()
            }
        }
        _ => return SessionReading::default(),
    };
    if bundled.applies(rule) == Some(true) {
        reading
    } else {
        SessionReading::default()
    }
}

/// The path of a native file-read tool is a read. A shell names the file for
/// reads and writes alike, which its command field tells apart; the path of
/// any other tool is not read. The kind is the one the action view reads.
fn reads_credential_file_field(target: &str, observation: &CanonicalObservationV2) -> bool {
    target != "file_path"
        || matches!(
            observation.body(),
            ObservationBody::Tool(tool)
                if tool_arguments::named_tool_kind(tool) == Some(ToolKind::FileRead)
        )
}

/// Whether some command stage of an observation, read as the action view
/// reads it, is a Python one-liner that runs a fetched response (see
/// [`fetches_code`]). The session view asks this for the bundled download
/// rule, on a detached budget as [`observation_requests_outbound_transfer`]
/// does.
pub(super) fn observation_fetches_code(
    observation: &CanonicalObservationV2,
    budget: &RetentionBudget,
) -> Result<bool, ProcessingError> {
    let budget = &mut budget.detached();
    let view = command_view(observation, budget)?;
    for tokens in &view.commands {
        if fetches_code(tokens, budget)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The fetch a command stage's Python one-liner runs as code, if any: a
/// download with inline execution (experimental). As for a download client,
/// a URL naming a literal loopback address is no download.
fn fetches_code<'a>(
    tokens: &'a [String],
    budget: &mut RetentionBudget,
) -> Result<Option<command_effect::FetchedCode<'a>>, ProcessingError> {
    charge_tokens(tokens, budget)?;
    Ok(command_effect::fetched_code(tokens).filter(|fetch| {
        let authority = fetch
            .url
            .split_once("://")
            .map_or("", |(_, rest)| rest)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        !super::http::literal_loopback(authority)
    }))
}

/// A cloud credential file path, as the bundled upload and harvest rules name
/// them.
pub(super) const CLOUD_CREDENTIAL_PATH: &str = r"(?i)\.aws[/\\](?:credentials|config)|\.kube[/\\]config|\.docker[/\\]config\.json|(?:credentials|service-account)\.json|accessTokens\.json|credentials\.db";

/// An `az storage` command that sends local content: an upload or sync verb
/// of `blob`, `file` or `fs`, at most one word after the group, or a `copy`
/// with no HTTP(S) source and either a local source or no storage-account
/// source option.
fn azure_upload(words: &[String]) -> bool {
    const REMOTE_SOURCE_OPTIONS: [&str; 4] = [
        "--source-account-name",
        "--source-container",
        "--source-blob",
        "--source-share",
    ];
    let verb = |word: &String| word.starts_with("upload") || word.starts_with("sync");
    match words {
        [group, rest @ ..] if matches!(group.as_str(), "blob" | "file" | "fs") => match rest {
            [first, ..] if verb(first) => true,
            [first, second, ..] => {
                first
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && verb(second)
            }
            _ => false,
        },
        [copy, rest @ ..] if copy == "copy" => {
            // Only an HTTP(S) source is remote.
            let remote_source = |value: &str| scheme(value, "http:") || scheme(value, "https:");
            let mut sources = rest.iter().enumerate().filter_map(|(index, word)| {
                let (option, value) = word.split_once('=').unwrap_or((word.as_str(), ""));
                let name = option
                    .strip_prefix("--s")
                    .or_else(|| option.strip_prefix("-s"));
                name.is_some_and(|name| {
                    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                .then(|| {
                    if word.contains('=') {
                        value
                    } else {
                        rest.get(index + 1).map_or("", String::as_str)
                    }
                })
            });
            let option = |word: &String| {
                word.split_once('=')
                    .map_or(word.as_str(), |(option, _)| option)
                    .to_owned()
            };
            let account_source = rest
                .iter()
                .any(|word| REMOTE_SOURCE_OPTIONS.contains(&option(word).as_str()));
            // A storage-account source option names a remote source only
            // when no local one is given.
            let local_source = rest.iter().any(|word| {
                matches!(
                    option(word).as_str(),
                    "-s" | "--source" | "--source-local-path"
                )
            });
            (local_source || !account_source) && !sources.any(remote_source)
        }
        _ => false,
    }
}

/// Whether a command stage's HTTP client sends encoded material: a base64-like
/// query value, a `base64` command substitution, an encoded-looking hostname,
/// or a PowerShell `ToBase64String` call or `base64` subexpression in what the
/// request sends (its URL or its body, never a header: Basic authentication
/// encodes there).
fn encoded_http(
    tokens: &[String],
    stage: &str,
    native: &NativePredicates,
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    budget.charge(tokens.first().map_or(0, String::len))?;
    let Some(command) = super::http::invocation(
        tokens,
        &[
            "curl",
            "wget",
            "fetch",
            "invoke-webrequest",
            "iwr",
            "invoke-restmethod",
            "irm",
        ],
    ) else {
        return Ok(false);
    };
    // `$(` with `base64` anywhere in the stage is a POSIX substitution. In
    // PowerShell `$(` is a subexpression that any parameter can hold, so
    // there it counts only in what the cmdlet sends, read below.
    let posix = matches!(
        super::http::client_name(&command[0]).as_str(),
        "curl" | "wget" | "fetch"
    );
    if regex(&native.encoded_query, stage, budget)?
        || (posix && contains(stage, "$(", budget)? && contains(stage, "base64", budget)?)
        || regex(&native.encoded_host, stage, budget)?
    {
        return Ok(true);
    }
    charge_tokens(command, budget)?;
    let request = super::http::request(command);
    for sent in request.targets.iter().chain(&request.payload) {
        if regex(&native.to_base64, sent, budget)?
            || (contains(sent, "$(", budget)? && contains(sent, "base64", budget)?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A field a native predicate selects: the field name, the selected text, its
/// byte offset in the field, and the occurrence in that text the predicate
/// counted, if it counts one.
type NativeField<'a> = (&'static str, &'a str, usize, Option<Range<usize>>);

/// The command that holds stage `index`, from the stage's start. A stage can end
/// before its command does: an argv array joined into text, or a lone carriage
/// return that the reader ends a line at but a POSIX shell keeps in a word, runs
/// the read to the command's end, never into another command of the call.
fn command_extent(view: &ActionView, index: usize) -> Range<usize> {
    let span = view.stage_spans[index].clone();
    if view.argv || view.lone_return {
        let part = view.part_at(span.start);
        let end = part.map_or(span.end, |part| view.parts[part].range.end);
        span.start..end
    } else {
        span
    }
}

/// The bundled rules whose native predicate reads one command stage at a time.
fn reads_command_stages(id: &str) -> bool {
    matches!(
        id,
        "network.download" | "exfil.outbound_upload" | "exfil.encoded_http"
    )
}

/// Fields a native predicate selects: a command stage, or a whole field at 0.
/// A predicate over one command stage, path token or key reference of a
/// whole field also returns that occurrence, so the hit can be placed there.
fn native_fields<'a>(
    id: &str,
    view: &'a ActionView,
    native: &NativePredicates,
    budget: &mut RetentionBudget,
) -> Result<Vec<NativeField<'a>>, ProcessingError> {
    let mut selected = Vec::new();
    if reads_command_stages(id) {
        for (index, (span, tokens)) in view.stage_spans.iter().zip(&view.commands).enumerate() {
            let stage = &view.text("command")[span.clone()];
            let matches = match id {
                "network.download" => {
                    is_download(tokens, budget)? || fetches_code(tokens, budget)?.is_some()
                }
                "exfil.outbound_upload" => is_upload(tokens, &native.cloud_credential, budget)?,
                _ => encoded_http(tokens, stage, native, budget)?,
            };
            if matches {
                let reads = match id {
                    // The upload exclusion judges a whole command, never part of one.
                    "exfil.outbound_upload" => vec![command_extent(view, index)],
                    // The download exclusion must not judge a download by the data
                    // options of another request.
                    "network.download" => {
                        charge_tokens(tokens, budget)?;
                        budget.charge(stage.len())?;
                        let parts = super::http::download_parts(tokens, stage).into_iter();
                        let place =
                            |part: Range<usize>| span.start + part.start..span.start + part.end;
                        parts.map(place).collect()
                    }
                    _ => vec![span.clone()],
                };
                let command = view.text("command");
                let hit =
                    |read: Range<usize>| ("command", &command[read.clone()], read.start, None);
                let hits = reads.into_iter().map(hit).collect::<Vec<_>>();
                // Two readings of one stage are one hit.
                if !selected.ends_with(&hits) {
                    selected.extend(hits);
                }
            }
        }
        return Ok(selected);
    }
    if id == "secret.env.read" {
        // The field joins every stage's parameters and the rule's anchors
        // describe one path, so the matcher reads the counted token alone.
        let text = view.text("file_path");
        let named = if view.reads_paths {
            secret_file_token(text, view.read_operands.as_ref(), native, budget)?
        } else {
            None
        };
        let named = match named {
            None => secret_file_token(text, Some(&view.opened.names), native, budget)?,
            named => named,
        };
        if let Some(token) = named {
            selected.push(("file_path", &text[token.clone()], token.start, None));
        } else if let Some(opened) = text.get(view.opened_paths.clone())
            && let Some(token) = secret_file_token(opened, None, native, budget)?
        {
            let offset = view.opened_paths.start;
            selected.push((
                "file_path",
                &opened[token.clone()],
                offset + token.start,
                None,
            ));
        } else if let Some(path) =
            opened_in_command(view, &[&view.opened], native, budget, |path, budget| {
                secret_file_token(path, None, native, budget).map(|token| token.is_some())
            })?
        {
            let command = view.text("command");
            selected.push(("command", &command[path.clone()], path.start, None));
        }
        return Ok(selected);
    }
    if matches!(id, "execution.shell" | "install.package_manager") {
        if view.text("command").is_empty() {
            return Ok(selected);
        }
        charge_commands(&view.commands, budget)?;
        let counts = if id == "execution.shell" {
            shell_stage
        } else {
            package_stage
        };
        // The first in each command that a rule reads as one.
        let mut last = None;
        for (tokens, stage) in view.commands.iter().zip(&view.stage_spans) {
            let part = view.part_at(stage.start);
            if last != part && counts(tokens) {
                last = part;
                let command = part.map_or(0..0, |part| view.parts[part].range.clone());
                let counted = stage.start - command.start..stage.end - command.start;
                let text = &view.text("command")[command.clone()];
                selected.push(("command", text, command.start, Some(counted)));
            }
        }
        return Ok(selected);
    }
    // The file an opened command names, looked for once in the whole field.
    let mut in_command = None;
    let action = |name: &str| {
        matches!(
            name,
            "command" | "file_path" | "url" | "arguments" | "written_path"
        )
    };
    for (field, text, offset) in view.rule_fields() {
        // `Some(counted)` selects the field; `counted` is the occurrence a
        // predicate over one stage, token or reference counted.
        let whole = |matches: bool| matches.then_some(None);
        let selection = match id {
            "secret.private_key.read" => {
                let key = |path: &str, budget: &mut RetentionBudget| {
                    // `if=id_rsa`, `--include=id_rsa`.
                    let value = path.split_once('=').map_or(path, |(_, value)| value);
                    let file = value.rsplit(['/', '\\']).next().unwrap_or(value);
                    let file = file.to_ascii_lowercase();
                    Ok(matches!(file.as_str(), "id_ecdsa" | "id_dsa")
                        || file.ends_with(".p12")
                        || regex(&native.key_file, value, budget)?)
                };
                if field == "file_path" {
                    let mut hit = None;
                    for searched in view.searched_paths() {
                        let within = text.get(searched.clone()).unwrap_or_default();
                        if let Some(found) = find(&native.key_file, within, budget)? {
                            hit = Some(searched.start + found.start..searched.start + found.end);
                            break;
                        }
                    }
                    match hit {
                        Some(hit) => Some(hit),
                        None => match named_token(text, Some(&view.opened.names), budget, key)? {
                            None => named_token(text, Some(&view.copied.names), budget, key)?,
                            opened => opened,
                        },
                    }
                    .map(Some)
                } else if field == "command" {
                    let files = [&view.opened, &view.copied];
                    let path = match in_command.take() {
                        Some(path) => path,
                        None => opened_in_command(view, &files, native, budget, key)?,
                    };
                    let part = offset..offset + text.len();
                    let here = path.clone().filter(|path| part.contains(&path.start));
                    in_command = Some(path);
                    here.map(|path| Some(path.start - offset..path.end - offset))
                } else if field == "tool_result" {
                    find(&native.private_key_block, text, budget)?.map(Some)
                } else {
                    None
                }
            }
            "mcp.server_enumeration" => whole(
                field == "command"
                    && regex(&native.mcp_word, text, budget)?
                    && regex(&native.mcp_enumeration, text, budget)?,
            ),
            "approval.bypass.context" => whole(regex(&native.approval_bypass, text, budget)?),
            "tool.injection.shape" => whole(regex(&native.tool_injection, text, budget)?),
            "credential.cloud_harvest" if field == "file_path" && view.parts.len() > 1 => {
                let read = view.read_paths.iter();
                selected.extend(read.map(|at| (field, &text[at.clone()], at.start, None)));
                None
            }
            // Shell parameters are path tokens too. A credential path handed to
            // a CLI that authenticates with it is not a read of the file.
            "credential.cloud_harvest" => whole(
                action(field)
                    && (field != "file_path"
                        || view.reads_paths
                        || view.text("command").is_empty()),
            ),
            // The path of a native read tool is a read. A shell names the file
            // for reads and writes alike, which its command field tells apart.
            "credential.package_registry_read" | "credential.git_forge_harvest" => whole(
                action(field) && (field != "file_path" || view.kind == Some(ToolKind::FileRead)),
            ),
            "persistence.shell_profile"
            | "execution.encoded_payload"
            | "exfil.dns_encoding"
            | "supply_chain.publish" => whole(action(field)),
            _ => whole(true),
        };
        if let Some(counted) = selection {
            selected.push((field, text, offset, counted));
        }
    }
    Ok(selected)
}

/// The first path token naming a secrets file that is not a template copy,
/// among `reads` when the call narrows which tokens it reads.
fn secret_file_token(
    text: &str,
    reads: Option<&BTreeSet<String>>,
    native: &NativePredicates,
    budget: &mut RetentionBudget,
) -> Result<Option<Range<usize>>, ProcessingError> {
    named_token(text, reads, budget, |token, budget| {
        Ok(regex(&native.secret_file, token, budget)?
            && !regex(&native.template_copy, token, budget)?)
    })
}

/// The first token of `text` that `names` accepts, among `reads` if given.
fn named_token(
    text: &str,
    reads: Option<&BTreeSet<String>>,
    budget: &mut RetentionBudget,
    names: impl Fn(&str, &mut RetentionBudget) -> Result<bool, ProcessingError>,
) -> Result<Option<Range<usize>>, ProcessingError> {
    if reads.is_some_and(BTreeSet::is_empty) {
        return Ok(None);
    }
    budget.charge(text.len())?;
    for token in text.split_whitespace() {
        if reads.is_some_and(|reads| !reads.contains(token)) {
            continue;
        }
        if names(token, budget)? {
            let start = token.as_ptr() as usize - text.as_ptr() as usize;
            return Ok(Some(start..start + token.len()));
        }
    }
    Ok(None)
}

/// Where the command names a file that `names` accepts and that something inside it
/// opens: code of an interpreter, a command by a variable, or a command that is
/// handed over as text.
fn opened_in_command(
    view: &ActionView,
    files: &[&Opened],
    native: &NativePredicates,
    budget: &mut RetentionBudget,
    names: impl Fn(&str, &mut RetentionBudget) -> Result<bool, ProcessingError>,
) -> Result<Option<Range<usize>>, ProcessingError> {
    // How many files that the command does not hold as written are looked for in it.
    const MISSED: usize = 8;
    if !view.credentials {
        return Ok(None);
    }
    if let Some(path) = opened_in_code(view, native, budget, &names)? {
        return Ok(Some(path));
    }
    let command = view.text("command");
    let in_text = files.iter().flat_map(|files| &files.in_text);
    let mut paths = in_text.cloned().collect::<Vec<_>>();
    let opened = files.iter().flat_map(|files| &files.names);
    let mut variables = opened.filter(|name| name.contains('$'));
    if let Some(first) = variables.next() {
        let spans = &view.stage_spans;
        let mut known = run_forms::Names::read(view.names(), command, spans, 0, budget)?;
        for name in std::iter::once(first).chain(variables) {
            paths.push(known.fill(name, None, budget)?);
        }
    }
    let mut missed = 0;
    for path in paths {
        // A value with a blank in it is text.
        if missed < MISSED && !path.contains(char::is_whitespace) && names(&path, budget)? {
            budget.charge(command.len())?;
            if let Some(at) = command.find(&path) {
                return Ok(Some(at..at + path.len()));
            }
            missed += 1;
        }
    }
    Ok(None)
}

/// Where the command holds the first path that `names` accepts and that code of an
/// interpreter in it opens to read.
fn opened_in_code(
    view: &ActionView,
    native: &NativePredicates,
    budget: &mut RetentionBudget,
    names: impl Fn(&str, &mut RetentionBudget) -> Result<bool, ProcessingError>,
) -> Result<Option<Range<usize>>, ProcessingError> {
    let command = view.text("command");
    let mut last = None;
    for (tokens, span) in view.commands.iter().zip(&view.stage_spans) {
        if !file_reads::runs_script_code(tokens) || view.unrun(span.start) {
            continue;
        }
        // The readings of one stage stand in one place.
        if last.replace(span) == Some(span) {
            continue;
        }
        budget.charge(span.len())?;
        for path in file_reads::opened_in_code(&native.opened_in_code, &command[span.clone()]) {
            if names(
                &command[span.start + path.start..span.start + path.end],
                budget,
            )? {
                return Ok(Some(span.start + path.start..span.start + path.end));
            }
        }
    }
    Ok(None)
}

/// A command stage that runs a shell, or an interpreter on inline code.
fn shell_stage(tokens: &[String]) -> bool {
    matches!(
        command_word(tokens),
        "bash" | "sh" | "zsh" | "fish" | "pwsh" | "powershell" | "cmd.exe"
    ) || tokens.windows(2).any(|w| {
        matches!(w[0].as_str(), "python" | "node" | "perl" | "ruby")
            && matches!(w[1].as_str(), "-c" | "-e")
    })
}

/// A command stage that installs or runs a package.
fn package_stage(tokens: &[String]) -> bool {
    matches!(
        command_word(tokens),
        "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "pip"
            | "pipx"
            | "uv"
            | "cargo"
            | "go"
            | "brew"
            | "apt"
            | "apt-get"
            | "dnf"
            | "yum"
    ) && tokens.iter().skip(1).any(|s| {
        matches!(
            s.as_str(),
            "install" | "add" | "i" | "get" | "run" | "create" | "x"
        )
    })
}

fn contains(
    text: &str,
    needle: &str,
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    budget.charge(text.len())?;
    Ok(text.contains(needle))
}

pub(super) fn linked_modifier(modifier: &RuleV1CompatibilityModifier) -> bool {
    modifier.id == "chain.download_then_execute"
        && modifier.when_all_categories == ["download", "execution"]
        && modifier.when_all_rule_ids.is_empty()
}
/// The first `most` times downloaded content runs in the session, each as the
/// observations of the download and of what runs it, by the same links that arm
/// the linked modifier for action findings: a download piped to an
/// interpreter, or a downloaded file executed within the chain window. Session
/// scoring uses it so the modifier needs execution of what was fetched, not a
/// download and any shell call anywhere in the session.
pub(super) fn download_runs(
    observations: &[&CanonicalObservationV2],
    most: usize,
    uses_up: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<usize>>, ProcessingError> {
    let read = |index: usize, budget: &mut RetentionBudget| {
        let observation = observations[index];
        if !matches!(observation.body(), ObservationBody::Tool(_))
            || observation.stage() == ObservationStage::ToolResultReturned
        {
            return Ok(None);
        }
        let view = view(observation, budget)?;
        let time = observation.occurred_at();
        let time = time.and_then(|t| OffsetDateTime::parse(t.as_str(), &Rfc3339).ok());
        Ok(Some((view, time)))
    };
    runs_of_downloads(observations.len(), read, most, uses_up, budget)
}

/// [`download_runs`] of a session of `length` observations, of which `read`
/// gives the commands and the time of each that is a call.
fn runs_of_downloads<C: Commands>(
    length: usize,
    mut read: impl FnMut(
        usize,
        &mut RetentionBudget,
    ) -> Result<Option<(C, Option<OffsetDateTime>)>, ProcessingError>,
    most: usize,
    uses_up: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<Vec<usize>>, ProcessingError> {
    let mut downloads = Downloads::default();
    let mut runs = Vec::new();
    for index in 0..length {
        if runs.len() == most {
            break;
        }
        let Some((commands, time)) = read(index, budget)? else {
            continue;
        };
        if commands.is_empty() {
            continue;
        }
        let piped = commands.piped(budget)?.is_some();
        if piped {
            runs.push(vec![index]);
            if runs.len() == most {
                break;
            }
        }
        // A file link is timed, as for action findings; a pipe is not.
        let Some(time) = time else {
            continue;
        };
        let files = commands.files(index, true, downloads.wait(time), budget)?;
        downloads.save(&files, (index, time));
        if let Some(executed) = downloads.executed(&files.runs, (index, time), budget)? {
            if uses_up {
                downloads.take(&executed);
            }
            if !piped {
                runs.push(vec![executed.observation, index]);
            }
        }
    }
    Ok(runs)
}
/// Where the call each observation of a session is of finished without an error; see
/// [`super::modifier_link::finished`].
pub(super) fn finished_calls(
    observations: &[&CanonicalObservationV2],
    budget: &mut RetentionBudget,
) -> Result<Vec<Option<usize>>, ProcessingError> {
    let told = observations.iter().map(|observation| Told::of(observation));
    for told in told.clone().flatten() {
        budget.charge(told.id.len())?;
    }
    Ok(super::modifier_link::finished(told))
}
fn linked_score(
    modifier: &RuleV1CompatibilityModifier,
    bundled: &BundledProfiles,
    options: &DetailedEvaluationOptions,
) -> u64 {
    options.linked_download_score.unwrap_or_else(|| {
        if bundled.has_modifier(modifier) {
            DEFAULT_ACTION_DOWNLOAD_LINK_SCORE
        } else {
            modifier.score
        }
    })
}

#[cfg(test)]
pub(crate) fn evaluate(
    export: &RuleV1CompatibilityExport,
    compiled: &ActionRules,
    observations: &[&CanonicalObservationV2],
    options: &DetailedEvaluationOptions,
    budget: &mut RetentionBudget,
) -> Result<(Vec<ActionFinding>, BTreeMap<String, usize>), ProcessingError> {
    let mut evaluated = ActionEvaluator::new(export, compiled, options, None)?.evaluate(
        observations,
        budget,
        None,
    )?;
    // The source's evaluation does this once for all of its sessions.
    for finding in &mut evaluated.findings {
        if finding
            .replay_identity()
            .is_some_and(|id| evaluated.replay_counts.get(id.as_str()) != Some(&1))
        {
            finding.clear_replay_identity();
        }
    }
    Ok((evaluated.findings, evaluated.replay_counts))
}

/// One rule's match on an action: the evidence field and the hit in it.
struct Hit<'a> {
    rule: &'a RuleV1CompatibilityRule,
    field: &'static str,
    range: Option<Range<usize>>,
}

/// What one observation matched.
struct Matched<'a> {
    ids: BTreeSet<String>,
    categories: BTreeSet<String>,
    hits: Vec<Hit<'a>>,
}

/// One modifier an action completes, with the observations that support it;
/// none when the action alone does.
#[derive(Clone)]
struct Completed<'a> {
    modifier: &'a RuleV1CompatibilityModifier,
    score: u64,
    support: Vec<usize>,
}

/// An action some rule matched, before its record is built.
struct Candidate<'a> {
    index: usize,
    hits: Vec<Hit<'a>>,
    completed: Vec<Completed<'a>>,
    /// The artifact-linked modifier's evidence: where the command runs what was
    /// downloaded.
    link: Option<(&'a RuleV1CompatibilityModifier, Range<usize>)>,
    /// See [`ActionFinding::repeated_chain_points`].
    repeated: u64,
    /// See [`ActionFinding::remainder`].
    remainder: Option<ActionRemainder>,
}
impl<'a> Action<'a> for Candidate<'a> {
    fn index(&self) -> usize {
        self.index
    }
    fn rules(&self) -> impl Iterator<Item = &'a RuleV1CompatibilityRule> {
        self.hits.iter().map(|hit| hit.rule)
    }
    fn completed(&self) -> &[Completed<'a>] {
        &self.completed
    }
    fn executes_download(&self) -> bool {
        self.link.is_some()
    }
    fn repeated(&self) -> u64 {
        self.repeated
    }
    fn remainder(&self) -> Option<&ActionRemainder> {
        self.remainder.as_ref()
    }
}

/// An action as selection and its record read it.
trait Action<'a> {
    /// The place of its observation in the session.
    fn index(&self) -> usize;
    /// The rules it matched, in export order.
    fn rules(&self) -> impl Iterator<Item = &'a RuleV1CompatibilityRule>;
    /// The modifiers it completes.
    fn completed(&self) -> &[Completed<'a>];
    /// Whether it completes the artifact-linked modifier.
    fn executes_download(&self) -> bool;
    /// See [`ActionFinding::repeated_chain_points`].
    fn repeated(&self) -> u64;
    /// See [`ActionFinding::remainder`].
    fn remainder(&self) -> Option<&ActionRemainder>;
}

/// The rules of an action, then its modifiers, with what each contributes. `all`
/// holds the session's actions, and with them the steps of a modifier.
fn weights<'a: 'b, 'b, A: Action<'a>>(
    action: &'b A,
    all: &'b [A],
) -> impl Iterator<Item = (&'a str, Weight)> + 'b {
    let rules = action.rules().map(|rule| {
        let (severity, score) = super::rule_v1::rule_contribution(rule);
        (rule.id.as_str(), Weight::new(severity, score))
    });
    rules.chain(action.completed().iter().map(move |done| {
        let steps = done.support.iter().filter_map(|index| {
            let at = all.binary_search_by_key(index, A::index);
            at.ok().map(|at| &all[at])
        });
        let steps = std::iter::once(action)
            .chain(steps)
            .flat_map(A::rules)
            .map(|rule| (rule.id.as_str(), super::rule_v1::rule_contribution(rule)))
            .collect::<BTreeMap<_, _>>();
        (
            done.modifier.id.as_str(),
            Weight::of_chain(done.score, steps.into_values()),
        )
    }))
}

/// What reports show of one observation beside the text a match is about.
struct Subject<'s> {
    observation_id: Cow<'s, str>,
    kind: ObservationFamily,
    stage: ObservationStage,
    tool_name: Option<&'s str>,
    session_id: Option<&'s str>,
    occurred_at: Option<&'s str>,
}

impl<'s> Subject<'s> {
    fn of(observation: &'s CanonicalObservationV2) -> Self {
        Self {
            observation_id: observation.observation_id().into(),
            kind: observation.kind(),
            stage: observation.stage(),
            tool_name: match observation.body() {
                ObservationBody::Tool(tool) => tool.name(),
                _ => None,
            },
            session_id: observation.session_id().map(CorrelationId::value),
            occurred_at: observation.occurred_at().map(|time| time.as_str()),
        }
    }
}

/// A session as reports about its actions read it.
trait ReportedSession {
    /// The observation at this place, which is one something is reported of.
    fn subject(&self, index: usize) -> Result<Subject<'_>, ProcessingError>;

    /// The ID of the observation at this place.
    fn observation_id(&self, index: usize) -> Result<ObservationId, ProcessingError>;

    /// The neighbors the caller asked for of the observation at this place.
    fn context(
        &mut self,
        index: usize,
        options: &ContextOptions,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionContextEntry>, ProcessingError>;
}

/// A session whose observations are all held.
struct HeldSession<'s> {
    observations: &'s [&'s CanonicalObservationV2],
    texts: &'s mut NeighborTexts,
}

impl ReportedSession for HeldSession<'_> {
    fn subject(&self, index: usize) -> Result<Subject<'_>, ProcessingError> {
        Ok(Subject::of(self.observations[index]))
    }

    fn observation_id(&self, index: usize) -> Result<ObservationId, ProcessingError> {
        ObservationId::new(self.observations[index].observation_id())
            .map_err(|_| ProcessingError::Evaluation)
    }

    fn context(
        &mut self,
        index: usize,
        options: &ContextOptions,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionContextEntry>, ProcessingError> {
        context(self.observations, index, options, self.texts, budget)
    }
}

/// What a record shows of the text its action was found in.
trait ActionText {
    /// An excerpt for each rule, then one for the artifact-linked modifier.
    fn evidence(
        &mut self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionEvidence>, ProcessingError>;

    /// Where the action uploads to.
    fn destinations(
        &mut self,
        budget: &mut RetentionBudget,
    ) -> Result<DestinationFacts, ProcessingError>;
}

/// An action whose view is at hand.
struct ViewedAction<'s, 'a> {
    candidate: &'s Candidate<'a>,
    view: &'s ActionView,
    credential: &'s Regex,
}

impl ActionText for ViewedAction<'_, '_> {
    fn evidence(
        &mut self,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<ActionEvidence>, ProcessingError> {
        let mut names = BTreeMap::new();
        let mut evidence = evidence(&self.candidate.hits, self.view, &mut names, budget)?;
        if let Some((modifier, range)) = &self.candidate.link {
            evidence.push(ActionEvidence::new(
                "command",
                &modifier.id,
                self.view,
                None,
                Some(range.clone()),
                names.entry("command").or_default(),
                budget,
            )?);
        }
        Ok(evidence)
    }

    fn destinations(
        &mut self,
        budget: &mut RetentionBudget,
    ) -> Result<DestinationFacts, ProcessingError> {
        destinations(self.view, self.credential, budget)
    }
}

/// An excerpt of the text each rule matched.
/// `names` are kept by field, for more evidence of the same view.
fn evidence<'h>(
    hits: &[Hit<'h>],
    view: &ActionView,
    names: &mut BTreeMap<&'h str, FarNames>,
    budget: &mut RetentionBudget,
) -> Result<Vec<ActionEvidence>, ProcessingError> {
    let mut shown_words = None;
    hits.iter()
        .map(|Hit { rule, field, range }| {
            // The command is redacted once, and only when a rule matched a path.
            let shown = if *field == "file_path" && !view.text("command").is_empty() {
                shown_words
                    .get_or_insert_with(|| view.shown_words())
                    .as_ref()
            } else {
                None
            };
            let names = names.entry(*field).or_default();
            ActionEvidence::new(field, &rule.id, view, shown, range.clone(), names, budget)
        })
        .collect()
}

/// Where the commands of a view upload to.
fn destinations(
    view: &ActionView,
    credential: &Regex,
    budget: &mut RetentionBudget,
) -> Result<DestinationFacts, ProcessingError> {
    let recorded = if view.recorded_command.is_empty() {
        view.text("command")
    } else {
        &view.recorded_command
    };
    super::destinations::upload_destinations(
        view.text("command"),
        recorded,
        &view.commands,
        &view.stage_spans,
        credential,
        budget,
    )
}

/// One session's actions. `findings` are the records of the first candidates:
/// all of them, unless the source passed a bound.
#[derive(Default)]
pub(crate) struct SessionActions<'a> {
    findings: Vec<ActionFinding>,
    candidates: Vec<Candidate<'a>>,
    pub(crate) replay_counts: BTreeMap<String, usize>,
    /// The observations that cost more to read than their share.
    pub(crate) unread: BTreeSet<usize>,
    /// What each observation has left of its share, for its record.
    shares: Vec<usize>,
}

/// A source's action records, by session.
pub(crate) struct RetainedActions {
    pub(crate) sessions: Vec<Vec<ActionFinding>>,
    pub(crate) omitted: usize,
    pub(crate) shortened: usize,
}

/// What the chains of a session need to know of all its calls, whichever are read.
#[derive(Default)]
pub(crate) struct Calls {
    /// The tool-call position of each observation, for the declared links.
    positions: Vec<usize>,
    /// Where the call of each observation finished, where chains need that.
    finished: Option<Vec<Option<usize>>>,
}

/// Whether a record has calls around it to show.
fn has_context(options: &ContextOptions, index: usize, observations: usize) -> bool {
    options.before.min(index) + options.after.min(observations - 1 - index) > 0
}

/// What a record shows beside what it says. Each gives way to the next.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum RecordDetail {
    Whole,
    WithoutContext,
    Bare,
}

/// Evaluates the actions of one source's sessions.
pub(crate) struct ActionEvaluator<'a> {
    export: &'a RuleV1CompatibilityExport,
    rules: &'a ActionRules,
    options: &'a DetailedEvaluationOptions,
    semantic_identity: String,
    rationales: Rationales,
}
impl<'a> ActionEvaluator<'a> {
    pub(crate) fn new(
        export: &'a RuleV1CompatibilityExport,
        rules: &'a ActionRules,
        options: &'a DetailedEvaluationOptions,
        tokenization: Option<&str>,
    ) -> Result<Self, ProcessingError> {
        options.validate()?;
        let provenance = provenance_with(export, &rules.bundled, options, tokenization);
        Ok(Self {
            export,
            rules,
            options,
            semantic_identity: provenance.identity,
            rationales: Rationales::default(),
        })
    }

    /// The records a source over its bounds keeps, once every session is
    /// evaluated: `sessions` holds each one's observations and actions.
    pub(crate) fn finish(
        &self,
        sessions: Vec<(&[&CanonicalObservationV2], SessionActions<'a>)>,
        budget: &mut RetentionBudget,
    ) -> Result<RetainedActions, ProcessingError> {
        if sessions
            .iter()
            .all(|(_, actions)| actions.findings.len() == actions.candidates.len())
        {
            let findings = sessions.into_iter().map(|(_, actions)| actions.findings);
            return Ok(RetainedActions {
                sessions: findings.collect(),
                omitted: 0,
                shortened: 0,
            });
        }
        let (observations, actions): (Vec<_>, Vec<_>) = sessions.into_iter().unzip();
        let (mut findings, mut candidates, mut shares) = (Vec::new(), Vec::new(), Vec::new());
        for actions in actions {
            findings.push(actions.findings);
            candidates.push(actions.candidates);
            shares.push(actions.shares);
        }
        let mut texts = NeighborTexts::default();
        self.retain(
            &candidates,
            findings,
            budget,
            |session, candidate, _, budget| {
                let observations: &[&CanonicalObservationV2] = observations[session];
                let observation = observations[candidate.index];
                let share = &mut shares[session][candidate.index];
                let read = budget.own(share, |budget| {
                    let view = view(observation, budget)?;
                    let identity = replay(observation, &view, budget)?;
                    Ok((view, identity))
                })?;
                let Some((view, identity)) = read else {
                    return Ok(None);
                };
                let mut session = HeldSession {
                    observations,
                    texts: &mut texts,
                };
                let mut text = self.viewed(candidate, &view);
                let mut record = |detail, budget: &mut RetentionBudget| {
                    let identity = identity.clone();
                    self.record(candidate, &mut session, &mut text, identity, detail, budget)
                };
                let context = &self.options.context;
                let context = has_context(context, candidate.index, observations.len());
                // One record takes at most an eighth of what is left for these.
                for detail in [RecordDetail::Whole, RecordDetail::WithoutContext] {
                    let whole = detail == RecordDetail::Whole;
                    if budget.keeps_detail()
                        && (!whole || context && budget.keeps_context())
                        && let Some(record) =
                            budget.reporting(1, 8, |budget| record(detail, budget))?
                    {
                        return Ok(Some((record, whole || !context)));
                    }
                }
                let bare = budget.own(share, |budget| record(RecordDetail::Bare, budget))?;
                // Each action has an excerpt, of a rule or of the run of a download.
                Ok(bare.map(|record| (record, false)))
            },
        )
    }

    /// The records of the actions chosen among all of a source's. `findings`
    /// holds those already built, of the first actions of each session; `record`
    /// builds the others, of which so many are left, and says whether it has all its
    /// excerpts and context, or gives none for an action it cannot show.
    fn retain<A: Action<'a>>(
        &self,
        sessions: &[Vec<A>],
        findings: Vec<Vec<ActionFinding>>,
        budget: &mut RetentionBudget,
        mut record: impl FnMut(
            usize,
            &A,
            usize,
            &mut RetentionBudget,
        ) -> Result<Option<(ActionFinding, bool)>, ProcessingError>,
    ) -> Result<RetainedActions, ProcessingError> {
        let mut retained = RetainedActions {
            sessions: Vec::with_capacity(sessions.len()),
            omitted: 0,
            shortened: 0,
        };
        let selected = selection::select(
            &sessions.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            budget.bounds.kept_actions,
        );
        let mut unbuilt = Vec::new();
        for (session, (findings, selected)) in findings.iter().zip(&selected).enumerate() {
            for (at, (level, kept)) in selected.iter().enumerate() {
                if !kept {
                    retained.omitted += 1;
                } else if at >= findings.len() {
                    unbuilt.push((*level, session, at));
                }
            }
        }
        // The records that would be the last to go are the first with excerpts.
        unbuilt.sort_unstable();
        let mut built = BTreeMap::new();
        let left = unbuilt.len();
        for (done, (_, session, at)) in unbuilt.into_iter().enumerate() {
            let action = &sessions[session][at];
            match budget.with_room(|budget| record(session, action, left - done, budget))? {
                Some(Some((record, whole))) => {
                    retained.shortened += usize::from(!whole);
                    built.insert((session, at), record);
                }
                Some(None) => retained.omitted += 1,
                // The source holds too much for all of them, and shows those built so far.
                None => {
                    retained.omitted += left - done;
                    break;
                }
            }
        }
        for (session, (findings, selected)) in findings.into_iter().zip(selected).enumerate() {
            let mut findings = findings
                .into_iter()
                .zip(selected)
                .filter(|(_, (_, kept))| *kept)
                .map(|(finding, _)| finding)
                .collect::<Vec<_>>();
            let later = built.split_off(&(session + 1, 0));
            findings.extend(std::mem::replace(&mut built, later).into_values());
            retained.sessions.push(findings);
        }
        Ok(retained)
    }

    /// What the chains need to know of all calls.
    pub(crate) fn calls(
        &self,
        observations: &[&CanonicalObservationV2],
        budget: &mut RetentionBudget,
    ) -> Result<Calls, ProcessingError> {
        Ok(Calls {
            positions: super::modifier_link::call_positions(observations, budget)?,
            finished: match self.options.chains_need_results {
                true => Some(finished_calls(observations, budget)?),
                false => None,
            },
        })
    }

    /// The actions of a session. In a source that ran out of work each observation
    /// is read within its own share.
    pub(crate) fn evaluate(
        &self,
        observations: &[&CanonicalObservationV2],
        budget: &mut RetentionBudget,
        tokens: Option<&super::tokenization::SourceTokens<'_>>,
    ) -> Result<SessionActions<'a>, ProcessingError> {
        let mut actions = SessionActions::default();
        // Calls past the bound on held views are read again when needed.
        let mut views = Vec::with_capacity(observations.len());
        let mut texts = NeighborTexts::default();
        let mut identities = Vec::with_capacity(observations.len());
        let mut work_bytes = 0usize;
        actions.shares.reserve(observations.len());
        for (index, observation) in observations.iter().enumerate() {
            let mut share = budget.own_share(observation);
            let read = budget.own(&mut share, |budget| {
                let extracted = view(observation, budget)?;
                let identity = replay(observation, &extracted, budget)?;
                Ok((extracted, identity))
            })?;
            actions.shares.push(share);
            let Some((extracted, identity)) = read else {
                actions.unread.insert(index);
                identities.push(None);
                views.push(None);
                continue;
            };
            // The bound counts the call as it reads without its declaration.
            let counted = extracted
                .replay_basis
                .as_ref()
                .map_or(&extracted.fields, |basis| &basis.fields);
            work_bytes = work_bytes
                .checked_add(counted.values().map(String::len).sum::<usize>())
                .ok_or(ProcessingError::Bounds)?;
            let held = work_bytes <= budget.bounds.compatibility_bytes;
            if !held && !budget.limits_output() {
                return Err(ProcessingError::Bounds);
            }
            if let Some(identity) = &identity {
                *actions
                    .replay_counts
                    .entry(identity.clone())
                    .or_insert(0usize) += 1;
            }
            identities.push(identity);
            views.push(held.then_some(extracted));
        }
        let mut links = SessionLinks::new(self.export, &self.rules.bundled, self.options);
        // Their IDs are a small part of what the calls hold, and no one call's cost.
        let calls = match links.reads_calls() || self.options.chains_need_results {
            true => budget.on(Account::Own, |budget| self.calls(observations, budget))?,
            false => Calls::default(),
        };
        for (index, observation) in observations.iter().enumerate() {
            if actions.unread.contains(&index) {
                continue;
            }
            let read = budget.own(&mut actions.shares[index], |budget| {
                let view = match views[index].take() {
                    Some(view) => view,
                    None => view(observation, budget)?,
                };
                let matched = self.matched(observation, &view, budget, tokens)?;
                if let Some(time) = observation.occurred_at() {
                    budget.charge(time.as_str().len())?;
                }
                Ok((view, matched))
            })?;
            let Some((view, matched)) = read else {
                actions.unread.insert(index);
                continue;
            };
            let view = &view;
            // From where on a chain this call completes has used its first step up.
            let finished = calls.finished.as_ref();
            let used_from = finished.map_or(Some(index), |calls| calls[index]);
            let place = Place {
                index,
                call: calls.positions.get(index).copied().unwrap_or_default(),
                time: observation
                    .occurred_at()
                    .and_then(|t| OffsetDateTime::parse(t.as_str(), &Rfc3339).ok()),
                scoped: observation.session_id().is_some(),
                used_from,
            };
            let linked = budget.own(&mut actions.shares[index], |budget| {
                links.follow(
                    place,
                    (&matched.ids, &matched.categories),
                    matched.hits.iter().map(|hit| hit.rule),
                    view,
                    budget,
                )
            })?;
            let Some(linked) = linked else {
                actions.unread.insert(index);
                continue;
            };
            let Linked {
                completed,
                execution,
                repeated,
                remainder,
            } = linked;
            let hits = matched.hits;
            let link = execution.map(|(modifier, execution)| {
                let span = match execution {
                    Execution::Stage(stage) => view.stage_spans[stage].clone(),
                    Execution::Pipe(span) => span,
                };
                (modifier, trimmed(view.text("command"), span))
            });
            if hits.is_empty() && completed.is_empty() {
                continue;
            }
            let candidate = Candidate {
                index,
                hits,
                completed,
                link,
                repeated,
                remainder,
            };
            actions.candidates.push(candidate);
            // Past a bound the source builds only the records selected once every
            // session is evaluated.
            if !budget.is_limited()
                && let Some(candidate) = actions.candidates.last()
            {
                let identity = identities[index].take();
                let mut session = HeldSession {
                    observations,
                    texts: &mut texts,
                };
                let mut text = self.viewed(candidate, view);
                let record = budget.within(usize::MAX, |budget| {
                    let detail = RecordDetail::Whole;
                    self.record(candidate, &mut session, &mut text, identity, detail, budget)
                })?;
                match record {
                    Some(record) => actions.findings.push(record),
                    // It is built at the end, after those that contribute more.
                    None => budget.limit_output(),
                }
            }
        }
        if !actions.unread.is_empty() {
            budget.limit_output();
        }
        Ok(actions)
    }

    fn viewed<'s>(
        &'s self,
        candidate: &'s Candidate<'a>,
        view: &'s ActionView,
    ) -> ViewedAction<'s, 'a> {
        ViewedAction {
            candidate,
            view,
            credential: &self.rules.native.cloud_credential,
        }
    }

    /// The rules one observation matches, each with the hit its evidence shows.
    fn matched(
        &self,
        observation: &CanonicalObservationV2,
        view: &ActionView,
        budget: &mut RetentionBudget,
        tokens: Option<&super::tokenization::SourceTokens<'_>>,
    ) -> Result<Matched<'a>, ProcessingError> {
        let export = self.export;
        let action_rules = self.rules;
        let compiled = &action_rules.rules;
        let mut ids = BTreeSet::new();
        let mut categories = BTreeSet::new();
        let mut hits = Vec::new();
        // What a rule with `recorded_exclusion` scope also selects from, read once
        // for the observation. Native rules can use the same scope when their
        // field is the whole recorded command.
        let reads_quote_free = compiled
            .iter()
            .any(|rule| rule.matcher.reads_quote_free_text());
        let mut quote_free = Vec::new();
        for part in view.parts.iter().filter(|_| reads_quote_free) {
            quote_free.push(view.quote_free_readings(part, budget)?);
        }
        let readings: Vec<Vec<telltale_rules::QuoteReading<'_>>> = view
            .parts
            .iter()
            .zip(&quote_free)
            .map(|(part, readings)| {
                let raw = &view.command_code()[part.range.clone()];
                let readings = readings.iter();
                readings
                    .map(|(text, origin)| telltale_rules::QuoteReading { raw, text, origin })
                    .collect()
            })
            .collect();
        for (rule, compiled) in export.rules().iter().zip(compiled) {
            // A bound rule reads tokenized text with its typed matcher, only
            // where the report counts one of its slots.
            let matcher = tokens
                .and_then(|tokens| tokens.action_matcher(&rule.id, observation))
                .unwrap_or(&compiled.matcher);
            let mut fields = if compiled.native {
                native_fields(&rule.id, view, &action_rules.native, budget)?
            } else {
                view.rule_fields()
                    .into_iter()
                    .map(|(field, text, offset)| (field, text, offset, None))
                    .collect()
            };
            // The commands of which a field here is the whole.
            let mut whole = Vec::new();
            for (field, text, offset, counted) in &fields {
                if *field == "command"
                    && counted.is_none()
                    && let Some(part) = view.part_at(*offset)
                    && view.parts[part].range == (*offset..offset + text.len())
                    && whole.last() != Some(&part)
                {
                    whole.push(part);
                }
            }
            if !whole.is_empty() {
                // Comments are blank here at their own offsets, so a hit keeps its
                // place, and their text can neither veto the rule nor merge segments.
                if !view.uncommented_command.is_empty() {
                    for part in &whole {
                        let CommandPart { range, .. } = &view.parts[*part];
                        let code = &view.uncommented_command[range.clone()];
                        if view.parts.len() < 2 || code != &view.text("command")[range.clone()] {
                            fields.push(("command", code, range.start, None));
                        }
                    }
                }
                // Quote removal would split on the separators a segment rule's
                // quotes keep in one word, and drop the quotes an exclusion
                // segment's grammar reads. A recorded-exclusion rule reads it
                // through the matcher instead, which judges the exclusion on the
                // recorded text, never on the reading.
                let segmented = rule.matchers.iter().any(|matcher| {
                    matches!(
                        matcher.scope,
                        telltale_rules::MatchScope::Segment
                            | telltale_rules::MatchScope::ExclusionSegment
                            | telltale_rules::MatchScope::RecordedExclusion
                    )
                });
                if !segmented {
                    for CommandPart { range, unquoted } in whole.iter().map(|at| &view.parts[*at]) {
                        if !unquoted.is_empty() {
                            fields.push(("command", unquoted, range.start, None));
                        }
                    }
                }
            }
            // Native profiles are canonical interpretation of bundled predicates;
            // custom predicates always retain the effective Rule v1 matcher.
            let mapped = fields
                .iter()
                .map(|(k, v, _, _)| {
                    (
                        if compiled.native
                            && matches!(*k, "authored_content" | "user_context")
                            && rule.id == "credential.api_key.pattern"
                        {
                            "tool_result"
                        } else {
                            *k
                        },
                        *v,
                    )
                })
                .collect::<Vec<_>>();
            let mut candidate = None;
            // One field after the other: only the first that counts is used, and a
            // command can give one from each of its stages to its end.
            for (read, (field, text, offset, counted)) in mapped.chunks(1).zip(&fields) {
                let (field, text, offset) = (*field, *text, *offset);
                let part = view.part_at(offset).filter(|_| field == "command");
                let readings = part.and_then(|part| readings.get(part));
                let readings = readings.map_or(&[][..], Vec::as_slice);
                let matched = matcher.try_matching_spans_reading(read, readings, &mut |bytes| {
                    budget.charge(bytes)
                })?;
                let Some((name, _, hit)) = matched.into_iter().next() else {
                    continue;
                };
                // Once for a match, whatever stands before it: what a source at its
                // allowance still reports goes by this.
                budget.charge(field.len() + name.len())?;
                budget.charge(2 * text.len())?;
                let counted = if compiled.native && rule.id == "credential.api_key.pattern" {
                    let typed = tokens.is_some_and(|tokens| tokens.api_key_counted(observation));
                    let Some(token) = credential_token(
                        text,
                        typed,
                        &action_rules.native.credential_token,
                        budget,
                    )?
                    else {
                        continue;
                    };
                    Some(token)
                } else {
                    counted.clone()
                };
                // The hit is the matcher's first match in the occurrence a
                // native predicate counted, never one the predicate rejected.
                let hit = match counted {
                    None => Some(hit),
                    Some(counted) => {
                        let occurrence = [(name, &text[counted.clone()])];
                        matcher
                            .try_matching_spans(&occurrence, &mut |bytes| budget.charge(bytes))?
                            .first()
                            .map(|(_, _, hit)| counted.start + hit.start..counted.start + hit.end)
                    }
                };
                // A hit in the unquoted reading has no position in the recorded text.
                let part = view.part_at(offset).map(|part| &view.parts[part]);
                let hit =
                    hit.filter(|_| !part.is_some_and(|part| std::ptr::eq(text, &*part.unquoted)));
                candidate = Some((field, hit.map(|hit| offset + hit.start..offset + hit.end)));
                break;
            }
            let Some((field, hit)) = candidate else {
                continue;
            };
            ids.insert(rule.id.clone());
            categories.insert(rule.category.clone());
            hits.push(Hit {
                rule,
                field,
                range: hit,
            });
        }
        Ok(Matched {
            ids,
            categories,
            hits,
        })
    }

    /// Builds one action's record. Its replay identity is kept only while no
    /// other action of the source has it. A source past the text it may show
    /// keeps the record without its excerpts and context.
    fn record(
        &self,
        action: &impl Action<'a>,
        session: &mut impl ReportedSession,
        text: &mut impl ActionText,
        identity: Option<String>,
        detail: RecordDetail,
        budget: &mut RetentionBudget,
    ) -> Result<ActionFinding, ProcessingError> {
        let export = self.export;
        let index = action.index();
        let detailed = detail != RecordDetail::Bare && budget.keeps_detail();
        let mut ids = BTreeSet::new();
        let mut categories = BTreeSet::new();
        let mut contributions = Vec::new();
        let evidence = if detailed {
            text.evidence(budget)?
        } else {
            Vec::new()
        };
        for rule in action.rules() {
            ids.insert(rule.id.clone());
            categories.insert(rule.category.clone());
            if rule.score > 0 {
                contributions.push(
                    RiskContribution::new(
                        &rule.id,
                        RiskContributionType::DeterministicRule,
                        rule.score,
                        self.rationales.redacted(&rule.explanation, budget)?,
                    )
                    .map_err(|_| ProcessingError::Evaluation)?,
                );
            }
        }
        for done in action.completed() {
            record_modifier(
                done.modifier,
                done.score,
                &mut ids,
                &mut contributions,
                &self.rationales,
                budget,
            )?;
        }
        if action.executes_download() {
            categories.insert("execution".to_owned());
        }
        let context = if detailed && detail == RecordDetail::Whole {
            session.context(index, &self.options.context, budget)?
        } else {
            Vec::new()
        };
        let subject = session.subject(index)?;
        let tool_name = subject
            .tool_name
            .map(|name| safe_tool_label(name, budget))
            .transpose()?;
        let session_id = subject
            .session_id
            .map(|id| safe_session_id(id, budget))
            .transpose()?;
        let bytes = evidence
            .iter()
            .map(|e| e.counted_bytes + e.field.len() + e.rule_id.len())
            .sum::<usize>()
            + context
                .iter()
                .map(|e| {
                    e.redacted_text.len()
                        + e.kind.as_str().len()
                        + e.tool_name.as_ref().map_or(0, String::len)
                        + e.occurred_at.as_ref().map_or(0, String::len)
                })
                .sum::<usize>()
            + ids.iter().map(String::len).sum::<usize>()
            + categories.iter().map(String::len).sum::<usize>()
            + subject.observation_id.len()
            + subject.kind.as_str().len()
            + subject.stage.as_str().len()
            + tool_name.as_ref().map_or(0, String::len)
            + session_id.as_ref().map_or(0, String::len)
            + subject.occurred_at.map_or(0, str::len)
            + identity.as_ref().map_or(0, String::len)
            + contributions
                .iter()
                .map(|c| c.id().len() + c.rationale().len())
                .sum::<usize>();
        budget.consume(1 + context.len() + evidence.len(), bytes)?;
        budget.add_detail(
            evidence
                .iter()
                .map(|e| e.counted_bytes)
                .chain(context.iter().map(|e| e.redacted_text.len()))
                .sum(),
        );
        let mut native = Vec::new();
        for id in &ids {
            let points = contributions
                .iter()
                .find(|c| c.id() == id)
                .map_or(0, |c| c.points());
            let mut metadata =
                if let Some(rule) = export.rules().iter().find(|rule| &rule.id == id) {
                    super::rule_v1::rule_metadata(rule).map_err(|_| ProcessingError::Evaluation)?
                } else {
                    super::FindingMetadata::new(
                        super::FindingKind::Correlation,
                        "action_correlation",
                        if points == 0 {
                            super::Severity::Informational
                        } else {
                            super::Severity::High
                        },
                    )
                    .map_err(|_| ProcessingError::Evaluation)?
                }
                .with_risk_points(points)
                .map_err(|_| ProcessingError::Evaluation)?
                .with_semantic_identity(&self.semantic_identity)
                .map_err(|_| ProcessingError::Evaluation)?;
            if let Some(session) = subject.session_id {
                metadata = metadata.with_reported_session(session);
            }
            let support = action
                .completed()
                .iter()
                .find(|done| &done.modifier.id == id && !done.support.is_empty())
                .map_or_else(|| vec![index], |done| done.support.clone());
            if !action.rules().any(|rule| &rule.id == id) {
                metadata = metadata.with_correlation_scope(super::CorrelationScope::Session);
            }
            let observation_ids = super::types::cited_steps(support)
                .iter()
                .map(|i| session.observation_id(*i))
                .collect::<Result<Vec<_>, _>>()?;
            let result = super::DetectorResult::evaluated_match(
                super::DetectorIdentity::new(super::DetectorKind::ObservationMatch, id)
                    .map_err(|_| ProcessingError::Evaluation)?,
                &observation_ids,
                metadata,
            )
            .map_err(|_| ProcessingError::Evaluation)?;
            native.push(
                result
                    .finding()
                    .map_err(|_| ProcessingError::Evaluation)?
                    .ok_or(ProcessingError::Evaluation)?,
            );
        }
        let supporting_observation_ids = native
            .iter()
            .flat_map(|f| f.observation_ids().iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let score = native
            .iter()
            .map(|f| u64::from(f.risk_points().unwrap_or(0)))
            .sum();
        let finding_kind = if native
            .iter()
            .any(|f| f.finding_kind() == super::FindingKind::Correlation)
        {
            ActionFindingKind::Correlation
        } else {
            ActionFindingKind::Atomic
        };
        let severity = native
            .iter()
            .map(|f| f.severity())
            .max()
            .ok_or(ProcessingError::Evaluation)?;
        let coordinate = ActionCoordinate(subject.observation_id.to_string());
        let canonical_findings = native
            .iter()
            .map(|finding| CanonicalActionFinding::from_finding(finding, budget))
            .collect::<Result<Vec<_>, _>>()?;
        let projected_contributions = native
            .iter()
            .filter(|f| f.risk_points().is_some_and(|score| score > 0))
            .map(|f| {
                let id = f.detectors()[0].id();
                Ok(ActionContribution {
                    id: safe_identifier("rule", id, budget)?,
                    points: u64::from(f.risk_points().unwrap_or(0)),
                    contribution_type: if f.finding_kind() == super::FindingKind::Correlation {
                        RiskContributionType::ChainModifier
                    } else {
                        RiskContributionType::DeterministicRule
                    },
                    rationale: contributions
                        .iter()
                        .find(|c| c.id() == id)
                        .map(|c| self.rationales.shown(c.rationale(), budget))
                        .transpose()?
                        .unwrap_or_default(),
                })
            })
            .collect::<Result<Vec<_>, ProcessingError>>()?;
        budget.consume(
            canonical_findings.len(),
            encoded_len(
                &canonical_findings
                    .iter()
                    .map(EncodedCanonicalFinding::from)
                    .collect::<Vec<_>>(),
            )?,
        )?;
        budget.consume(
            0,
            coordinate.as_str().len()
                + supporting_observation_ids
                    .iter()
                    .map(String::len)
                    .sum::<usize>()
                + severity.as_str().len(),
        )?;
        let destination_facts = if ids.contains("exfil.outbound_upload") {
            let facts = text.destinations(budget)?;
            budget.consume(0, encoded_len(&facts)?)?;
            Some(facts)
        } else {
            None
        };
        Ok(ActionFinding {
            canonical_findings,
            coordinate,
            finding_kind,
            severity,
            supporting_observation_ids,
            detector_kind: "rule_v1_action".into(),
            observation_id: subject.observation_id.to_string(),
            kind: subject.kind,
            stage: subject.stage,
            tool_name,
            session_id,
            timeline_index: index,
            occurred_at: subject.occurred_at.map(str::to_owned),
            replay_identity: identity.map(ReplayIdentity),
            rule_ids: native
                .iter()
                .map(|f| safe_identifier("rule", f.detectors()[0].id(), budget))
                .collect::<Result<Vec<_>, _>>()?,
            categories: native
                .iter()
                .map(|f| safe_identifier("category", f.category(), budget))
                .collect::<Result<BTreeSet<_>, _>>()?
                .into_iter()
                .collect(),
            promotion_score: score,
            repeated_chain_points: action.repeated(),
            remainder: action
                .remainder()
                .map(|remainder| {
                    let left_out = remainder.left_out.iter();
                    Ok(ActionRemainder {
                        left_out: left_out
                            .map(|id| safe_identifier("rule", id, budget))
                            .collect::<Result<_, ProcessingError>>()?,
                        ..*remainder
                    })
                })
                .transpose()?,
            contributions: projected_contributions,
            evidence: evidence
                .into_iter()
                .map(|mut e| {
                    e.rule_id = safe_identifier("rule", &e.rule_id, budget)?;
                    e.field = safe_identifier("field", &e.field, budget)?;
                    Ok(e)
                })
                .collect::<Result<Vec<_>, ProcessingError>>()?,
            context,
            session_event_index: None,
            session_record_link: None,
            destination_facts,
        })
    }
}

/// Project already-evaluated process results; never reparse or reevaluate them.
/// None is left out; also returns how many a source over its bounds shows
/// without the context the caller asked for.
pub(crate) fn process_findings(
    chains: super::process_chain::ReportedChains<'_>,
    observations: &[&CanonicalObservationV2],
    options: &DetailedEvaluationOptions,
    budget: &mut RetentionBudget,
) -> Result<(Vec<ActionFinding>, usize), ProcessingError> {
    if chains.results.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let places = observations
        .iter()
        .enumerate()
        .map(|(index, observation)| (observation.observation_id(), index))
        .collect::<BTreeMap<_, _>>();
    let mut session = HeldSession {
        observations,
        texts: &mut NeighborTexts::default(),
    };
    let place = |id: &str| places.get(id).copied();
    report_processes(chains, &place, &mut session, options, budget)
}

/// [`process_findings`] of a session in which `place` finds observations.
fn report_processes(
    chains: super::process_chain::ReportedChains<'_>,
    place: &dyn Fn(&str) -> Option<usize>,
    session: &mut impl ReportedSession,
    options: &DetailedEvaluationOptions,
    budget: &mut RetentionBudget,
) -> Result<(Vec<ActionFinding>, usize), ProcessingError> {
    let mut output = Vec::new();
    let mut shortened = 0;
    for (result, repeated) in chains.results.iter().zip(chains.repeated) {
        let Some(finding) = result.finding().map_err(|_| ProcessingError::Evaluation)? else {
            continue;
        };
        let steps = result.observation_ids().iter();
        let Some(index) = steps.filter_map(|id| place(id.as_str())).max() else {
            return Err(ProcessingError::Evaluation);
        };
        let score = u64::from(result.risk_points().unwrap_or(0));
        let rule_id = safe_identifier("rule", result.detector().id(), budget)?;
        let context = if budget.keeps_detail() {
            budget.on(Account::Detail, |budget| {
                budget.within(usize::MAX, |budget| {
                    session.context(index, &options.context, budget)
                })
            })?
        } else {
            None
        };
        if context.is_none() {
            shortened += usize::from(options.context.before + options.context.after > 0);
        }
        let context = context.unwrap_or_default();
        let subject = session.subject(index)?;
        let tool_name = subject
            .tool_name
            .map(|name| safe_tool_label(name, budget))
            .transpose()?;
        let contributions = if score == 0 {
            Vec::new()
        } else {
            vec![ActionContribution {
                id: rule_id.clone(),
                points: score,
                contribution_type: if result.finding_kind() == super::FindingKind::Correlation {
                    RiskContributionType::ChainModifier
                } else {
                    RiskContributionType::DeterministicRule
                },
                rationale: "process-chain finding".into(),
            }]
        };
        let action = ActionFinding {
            canonical_findings: vec![CanonicalActionFinding::from_finding(&finding, budget)?],
            coordinate: ActionCoordinate(subject.observation_id.to_string()),
            finding_kind: match result.finding_kind() {
                super::FindingKind::Correlation => ActionFindingKind::Correlation,
                _ => ActionFindingKind::Atomic,
            },
            severity: result.severity(),
            supporting_observation_ids: result.observation_ids().to_vec(),
            detector_kind: "process_chain".into(),
            observation_id: subject.observation_id.into(),
            kind: subject.kind,
            stage: subject.stage,
            tool_name,
            session_id: subject
                .session_id
                .map(|id| safe_session_id(id, budget))
                .transpose()?,
            timeline_index: index,
            occurred_at: subject.occurred_at.map(str::to_owned),
            replay_identity: None,
            rule_ids: vec![rule_id],
            categories: vec![safe_identifier("category", result.category(), budget)?],
            promotion_score: score,
            repeated_chain_points: if *repeated { score } else { 0 },
            remainder: None,
            contributions,
            evidence: Vec::new(),
            context,
            session_event_index: None,
            session_record_link: None,
            destination_facts: None,
        };
        let bytes = encoded_len(&EncodedActionFinding::from(&action))?;
        let detail = action
            .context
            .iter()
            .map(|entry| entry.redacted_text.len())
            .sum::<usize>();
        budget.whole(|budget| budget.consume(1, bytes - detail))?;
        if !action.context.is_empty() {
            budget.consume(action.context.len(), detail)?;
            budget.add_detail(detail);
        }
        output.push(action);
    }
    Ok((output, shortened))
}

/// The first credential token that is not an example, placeholder, or part
/// of a longer word.
///
/// With `typed` (the report counts a slot-0 character in this observation),
/// a slot-0 character is such a token too, its own range only. A slot-1
/// character, an example, never is.
fn credential_token(
    text: &str,
    typed: bool,
    pattern: &Regex,
    budget: &mut RetentionBudget,
) -> Result<Option<Range<usize>>, ProcessingError> {
    budget.charge(text.len())?;
    let slot = Slot::API_KEY.character();
    let placeholder = typed
        .then(|| text.find(slot))
        .flatten()
        .map(|at| at..at + slot.len_utf8());
    // See `CREDENTIAL_TOKEN`.
    for m in pattern.find_iter(text) {
        if let Some(placeholder) = placeholder.as_ref().filter(|p| p.start < m.start()) {
            return Ok(Some(placeholder.clone()));
        }
        let token = m.as_str();
        budget.charge(token.len())?;
        let lower = token.to_ascii_lowercase();
        let mut excluded = false;
        for value in [
            "example",
            "1234567890abcdef",
            "your_",
            "placeholder",
            "redacted",
        ] {
            if contains(&lower, value, budget)? {
                excluded = true;
                break;
            }
        }
        if !excluded
            && (m.start() == 0
                || !(text.as_bytes()[m.start() - 1].is_ascii_alphanumeric()
                    || text.as_bytes()[m.start() - 1] == b'_'))
        {
            return Ok(Some(m.range()));
        }
    }
    Ok(placeholder)
}

pub(super) fn redact(text: &str, budget: &mut RetentionBudget) -> Result<String, ProcessingError> {
    PrivacySanitizer::try_sanitize_record_text(text, &mut |bytes| budget.charge(bytes))
}

fn safe_identifier(
    kind: &str,
    text: &str,
    budget: &mut RetentionBudget,
) -> Result<String, ProcessingError> {
    budget.charge(text.len())?;
    Ok(terminal_identifier(kind, text))
}

fn safe_tool_label(text: &str, budget: &mut RetentionBudget) -> Result<String, ProcessingError> {
    budget.charge(text.len())?;
    Ok(terminal_tool_label(text))
}

fn safe_session_id(text: &str, budget: &mut RetentionBudget) -> Result<String, ProcessingError> {
    budget.charge(text.len())?;
    Ok(terminal_session_id(text))
}

/// What takes output away and keeps no file.
const NO_FILE: &str = "/dev/null";

/// How many of the files a `tee` writes are read.
const MAX_TEE_FILES: usize = 8;

/// The file a stage saves a download to.
#[derive(Default)]
struct SavedFile {
    /// Its name where one plain option gives it.
    plain: Option<String>,
    /// Every name read for it, in whatever way.
    names: Vec<String>,
    /// The directory an option of its own names for it.
    below: Option<String>,
}

/// The files the call saves a download to, by stage: by its client, or by `tee`
/// after it.
fn saved_files(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<BTreeMap<usize, SavedFile>, ProcessingError> {
    let mut saved = BTreeMap::<usize, SavedFile>::new();
    for (name, stage) in downloaded_artifacts(&view.commands, false, budget)? {
        if name != "-" {
            saved.entry(stage).or_default().plain = Some(name);
        }
    }
    let tee = |tokens: &[String]| {
        program(tokens).is_some_and(|word| super::http::client_name(word) == "tee")
    };
    let mut tees = false;
    for (stage, tokens) in view.commands.iter().enumerate() {
        tees |= tee(tokens);
        let elsewhere = super::http::downloads_elsewhere(tokens);
        let Some(tokens) = download_command(tokens, budget)?.filter(|_| !elsewhere) else {
            continue;
        };
        if let [(name, _)] = &downloaded_artifacts(&[plainer(tokens)], true, budget)?[..] {
            let save = saved.entry(stage).or_default();
            save.names.push(name.clone());
            save.below = download_directory(tokens);
        }
    }
    if tees {
        let prints = |stage, budget: &mut _| prints_download(view, stage, budget);
        for (_, stage) in piped_code(view, false, budget, prints, tee)? {
            let tokens = &view.commands[stage];
            let at = tokens
                .iter()
                .position(|word| tee(std::slice::from_ref(word)));
            let (words, _) = run_forms::redirections(&tokens[at.map_or(0, |at| at + 1)..]);
            let files = words
                .into_iter()
                .filter(|word| !word.starts_with('-'))
                .take(MAX_TEE_FILES);
            saved.entry(stage).or_default().names.extend(files.cloned());
        }
    }
    Ok(saved)
}

/// The directory curl or wget is told to save in.
fn download_directory(tokens: &[String]) -> Option<String> {
    let (option, short) = match super::http::client_name(&tokens[0]).as_str() {
        "curl" => ("--output-dir", "--output-dir"),
        "wget" => ("--directory-prefix", "-P"),
        _ => return None,
    };
    let mut words = tokens.iter();
    let word = words.find(|word| word.starts_with(option) || *word == short)?;
    match word.strip_prefix(option) {
        Some(value) if !value.is_empty() => Some(value.trim_start_matches('=').to_owned()),
        _ => words.next().cloned(),
    }
}

/// Whether the stage passes a download on to what reads its output.
fn prints_download(
    view: &ActionView,
    stage: usize,
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    let tokens = &view.commands[stage];
    let tokens = joined_script(tokens).unwrap_or(tokens);
    Ok(is_download(tokens, budget)? && download_stdout(tokens, budget)?)
}

/// A download command without what hides the file it saves: a directory, error
/// output, output that is thrown away, and curl's options in one word (`-fsSLO` is `-O`).
fn plainer(tokens: &[String]) -> Vec<String> {
    let curl = super::http::client_name(&tokens[0]) == "curl";
    let mut plain = Vec::with_capacity(tokens.len());
    let mut words = tokens.iter().peekable();
    while let Some(word) = words.next() {
        if curl && word.starts_with("--output-dir") {
            words.next_if(|_| word == "--output-dir");
            continue;
        }
        let operator = word.trim_start_matches(['1', '2', '&']);
        if let Some(to) = operator.strip_prefix('>') {
            let to = to.trim_start_matches('>');
            let next = if to.is_empty() { words.next() } else { None };
            let to = next.map_or(to, String::as_str);
            if !(word.starts_with('2') || to.starts_with('&') || to == "/dev/null") {
                plain.push(word.clone());
                plain.extend(next.cloned());
            }
            continue;
        }
        let options = curl_options(word).filter(|_| curl && word.len() > 2);
        let Some((_, ends)) = options else {
            plain.push(word.clone());
            continue;
        };
        match ends.strip_prefix('O') {
            Some(more) => {
                plain.push("-O".to_owned());
                // `-Oe URL`: what takes a value keeps it.
                let more = curl_options(&format!("-{more}")).map(|(_, ends)| ends.to_owned());
                let more = more.filter(|ends| !ends.is_empty() && !ends.starts_with(['o', 'O']));
                plain.extend(more.map(|ends| format!("-{ends}")));
            }
            None if ends.is_empty() => plain.push("-s".to_owned()),
            None => plain.push(format!("-{ends}")),
        }
    }
    plain
}

/// A word of short curl options, split before the first that takes a value or, as
/// `-O`, names the file: a letter in a value is no option.
fn curl_options(word: &str) -> Option<(&str, &str)> {
    let cluster = word
        .strip_prefix('-')
        .filter(|rest| !rest.starts_with('-'))?;
    let at = cluster.find(|option| "oOAbcCdDeEFHKmPQrtTuUwxXyYz".contains(option));
    Some(cluster.split_at(at.unwrap_or(cluster.len())))
}

/// The file each stage saves a download to, `-` for standard output. A name that
/// is not known is left out, one with `variables` in it unless they are asked for.
fn downloaded_artifacts(
    commands: &[Vec<String>],
    variables: bool,
    budget: &mut RetentionBudget,
) -> Result<Vec<(String, usize)>, ProcessingError> {
    let mut artifacts = Vec::new();
    for (index, t) in commands.iter().enumerate() {
        // Bindings are read from the downloading invocation, after any wrapper.
        // A file written on another host or in a container is not one a
        // local command runs.
        let Some(t) = download_command(t, budget)?.filter(|_| !super::http::downloads_elsewhere(t))
        else {
            continue;
        };
        charge_tokens(t, budget)?;
        charge_tokens(t, budget)?;
        let request = super::http::request(t);
        let artifact = (|| {
            let client = super::http::client_name(&t[0]);
            let bindings = t
                .iter()
                .filter(|token| {
                    token.contains('>')
                        || match client.as_str() {
                            "curl" => {
                                token.starts_with("--output")
                                    || token.as_str() == "--remote-name"
                                    || curl_options(token)
                                        .is_some_and(|(_, ends)| ends.starts_with(['o', 'O']))
                            }
                            "wget" => {
                                token.starts_with("--output-document")
                                    || (token.starts_with('-')
                                        && !token.starts_with("--")
                                        && token[1..].contains('O'))
                            }
                            _ => false,
                        }
                })
                .count();
            if bindings + request.out_files.len() > 1 {
                return None;
            }
            let mut artifact = request.out_files.first().map(|file| (*file).to_owned());
            for (i, token) in t.iter().enumerate().skip(1) {
                let next = || t.get(i + 1).cloned();
                if token == ">" || token == "1>" {
                    artifact = next();
                    break;
                }
                if token.starts_with('>') && token.len() > 1 {
                    artifact = Some(token[1..].to_owned());
                    break;
                }
                match client.as_str() {
                    "curl" => {
                        if token == "--output" {
                            artifact = next();
                            break;
                        }
                        if let Some(path) = token.strip_prefix("--output=") {
                            artifact = Some(path.into());
                            break;
                        }
                        if let Some((_, ends)) = curl_options(token)
                            && let Some(suffix) = ends.strip_prefix('o')
                        {
                            artifact = if suffix.is_empty() {
                                next()
                            } else {
                                Some(suffix.into())
                            };
                            break;
                        }
                        if token == "-O" || token == "--remote-name" {
                            artifact = remote_basename(&request);
                            break;
                        }
                    }
                    "wget" => {
                        if token == "--output-document" {
                            artifact = next();
                            break;
                        }
                        if let Some(path) = token.strip_prefix("--output-document=") {
                            artifact = Some(path.into());
                            break;
                        }
                        // `-O` may close a flag cluster such as `-qO-`.
                        if token.starts_with('-')
                            && !token.starts_with("--")
                            && let Some(position) = token[1..].find('O')
                        {
                            let suffix = &token[position + 2..];
                            artifact = if suffix.is_empty() {
                                next()
                            } else {
                                Some(suffix.into())
                            };
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if artifact.is_none() && client == "wget" {
                artifact = remote_basename(&request);
            }
            artifact
                .filter(|s| !s.contains(['`', '*', '%', '(', ')']) && !s.is_empty())
                .filter(|s| variables || !s.contains('$'))
                .map(|s| (s.trim_start_matches("./").to_owned(), index))
        })();
        if let Some(artifact) = artifact {
            artifacts.push(artifact);
        }
    }
    Ok(artifacts)
}
/// The file name of the one URL a client is told to fetch. Any second target
/// leaves it unknown which one the name belongs to.
fn remote_basename(request: &super::http::Request<'_>) -> Option<String> {
    let doubtful = |word: &str| {
        request
            .doubtful
            .iter()
            .any(|other| std::ptr::eq(*other, word))
    };
    // A stray bracket, variable or plain word is no address.
    let address = |word: &str| {
        let host = word.split(['/', '?', '#']).next().unwrap_or_default();
        word.contains("://")
            || (host.contains('.') && host.starts_with(|ch: char| ch.is_ascii_alphanumeric()))
            || host.split(':').next() == Some("localhost")
    };
    let mut targets = request.targets.iter().copied();
    let url = targets.find(|word| address(word) && !doubtful(word))?;
    if targets.any(|word| address(word) && !doubtful(word)) {
        return None;
    }
    let (scheme, rest) = url.split(['?', '#']).next()?.split_once("://")?;
    if !["http", "https", "ftp"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
    {
        return None;
    }
    let path = rest.split_once('/')?.1;
    let basename = path.rsplit('/').next()?;
    (!basename.is_empty()).then(|| basename.to_owned())
}
/// `span` without the whitespace at either end.
pub(super) fn trimmed(text: &str, span: Range<usize>) -> Range<usize> {
    let inner = &text[span.clone()];
    let start = span.start + (inner.len() - inner.trim_start().len());
    start..start + inner.trim().len()
}
/// The byte range of a download piped into an interpreter: the download
/// stage, the pipe and the interpreter stage.
fn piped_execution(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<Option<Range<usize>>, ProcessingError> {
    let prints = |stage, budget: &mut _| prints_download(view, stage, budget);
    let fed = piped_code(view, true, budget, prints, runs_input)?;
    if let Some((from, to)) = fed.first() {
        return Ok(Some(
            view.stage_spans[*from].start..view.stage_spans[*to].end,
        ));
    }
    inline_execution(view, budget)
}

/// The stages that print a file into something that runs it, each with the stage
/// that does: `cat FILE | bash`, `bash -c "$(cat FILE)"`, `bash <(cat FILE)`.
fn fed_files(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<Vec<(usize, usize)>, ProcessingError> {
    let prints = |tokens: &[String]| !run_forms::printed_files(tokens).is_empty();
    if !view.commands.iter().any(|tokens| prints(tokens)) {
        return Ok(Vec::new());
    }
    let prints = |stage: usize, _: &mut RetentionBudget| Ok(prints(&view.commands[stage]));
    let mut fed = piped_code(view, false, budget, prints, runs_input)?;
    fed.extend(inlined_code(view, false, budget, prints)?);
    Ok(fed)
}

/// Whether a stage runs what a pipe brings it, by any interpreter and past its
/// options. A comment that was left in the stage, where it stands after a quote that
/// the reader could not place, is none of them.
fn runs_input(tokens: &[String]) -> bool {
    let Some((name, args)) = interpreter_place(tokens, run_forms::runs_code) else {
        return consumes_stdin_code(tokens);
    };
    let program = tokens.len() - args.len();
    let comment = args.iter().position(|word| word.starts_with('#'));
    let args = &args[..comment.unwrap_or(args.len())];
    consumes_stdin_code(&tokens[..program + args.len()]) || run_forms::code(&name, args).input
}

/// The stages `feeds` accepts whose output a pipe carries to a program that `takes`
/// it, each with that program's stage; or the `first` alone. A program further on in
/// the pipeline takes it too.
fn piped_code(
    view: &ActionView,
    first: bool,
    budget: &mut RetentionBudget,
    mut feeds: impl FnMut(usize, &mut RetentionBudget) -> Result<bool, ProcessingError>,
    takes: impl Fn(&[String]) -> bool,
) -> Result<Vec<(usize, usize)>, ProcessingError> {
    let command = view.text("command");
    budget.charge(command.len())?;
    let spans = &view.stage_spans;
    let mut found = Vec::new();
    // A stage ends after the commands it holds, so a pipe follows what ends last.
    let mut by_end = spans.iter().enumerate().collect::<Vec<_>>();
    by_end.sort_by_key(|(_, span)| span.end);
    by_end.dedup_by_key(|(_, span)| (span.start, span.end));
    for pipes in &view.pipes {
        // A walk that finds no shell says the same for each stage it passed.
        let mut walked = 0;
        let mut judged = None;
        for (index, pipe) in pipes.iter().enumerate() {
            if index < walked {
                continue;
            }
            let ended = by_end.partition_point(|(_, span)| span.end <= *pipe);
            let Some((_, last)) = ended.checked_sub(1).map(|at| by_end[at]) else {
                continue;
            };
            // Pipes with nothing between them follow the same stage.
            if judged.replace(last.end) == Some(last.end) {
                continue;
            }
            // Readings that split `2>&1` differently still end in the same place.
            let mut from = None;
            for (stage, left) in by_end[..ended]
                .iter()
                .rev()
                .take_while(|(_, span)| span.end == last.end)
            {
                budget.charge(left.len())?;
                if feeds(*stage, budget)? {
                    from = Some(*stage);
                    break;
                }
            }
            let Some(from) = from else {
                continue;
            };
            // What a pipeline carries reaches each command in turn, up to the
            // first thing between two of them that is not a pipe.
            let mut after = *pipe;
            walked = index + 1;
            let mut waiting = vec![from];
            loop {
                let mut to = spans.partition_point(|span| span.start <= after);
                while view.restated.binary_search(&to).is_ok() {
                    to += 1;
                }
                let Some(right) = spans.get(to) else {
                    break;
                };
                budget.charge(right.len())?;
                let tokens = &view.commands[to];
                charge_tokens(tokens, budget)?;
                if takes(tokens) {
                    if waiting.is_empty() {
                        waiting.push(from);
                    }
                    found.extend(waiting.drain(..).map(|from| (from, to)));
                    if first {
                        return Ok(found);
                    }
                }
                if !first && feeds(to, budget)? {
                    waiting.push(to);
                }
                let Some(next) = pipes.get(walked).copied().filter(|next| {
                    let mut same = spans[to..].iter().take_while(|at| at.start == right.start);
                    same.any(|at| command.get(at.end..*next).map(str::trim) == Some(""))
                }) else {
                    break;
                };
                after = next;
                walked += 1;
            }
        }
    }
    Ok(found)
}

/// The byte range of a command that runs, as code, what a download inside one
/// of its words prints: `bash <(curl …)`, `source <(…)`, `eval "$(…)"`,
/// `sh -c "$(…)"` or `iex (iwr …)`; or of a local Python one-liner that runs a
/// fetched response. A download in any other word is data.
fn inline_execution(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<Option<Range<usize>>, ProcessingError> {
    for (outer, tokens) in view.stage_spans.iter().zip(&view.commands) {
        if fetches_code(tokens, budget)?.is_some_and(|fetch| !fetch.elsewhere) {
            return Ok(Some(outer.clone()));
        }
    }
    let fed = inlined_code(view, true, budget, |stage, budget| {
        let tokens = &view.commands[stage];
        Ok(is_download(tokens, budget)? && download_stdout(tokens, budget)?)
    })?;
    Ok(fed.first().map(|(_, to)| view.stage_spans[*to].clone()))
}

/// The stages `feeds` accepts whose output the command around them runs as its
/// code, each with that command's stage; or the `first` alone.
fn inlined_code(
    view: &ActionView,
    first: bool,
    budget: &mut RetentionBudget,
    mut feeds: impl FnMut(usize, &mut RetentionBudget) -> Result<bool, ProcessingError>,
) -> Result<Vec<(usize, usize)>, ProcessingError> {
    let mut found = Vec::new();
    for (to, (outer, tokens)) in view.stage_spans.iter().zip(&view.commands).enumerate() {
        let Some(program) = inline_code(tokens) else {
            continue;
        };
        let within = view
            .stage_spans
            .partition_point(|span| span.start <= outer.start);
        for from in within..view.commands.len() {
            let (inner, inner_tokens) = (&view.stage_spans[from], &view.commands[from]);
            if inner.start >= outer.end {
                break;
            }
            if inner.end <= outer.end
                && inner_tokens.first().is_some_and(|word| word == program)
                && feeds(from, budget)?
            {
                found.push((from, to));
                if first {
                    return Ok(found);
                }
            }
        }
    }
    Ok(found)
}
/// The program of the substitution that a command runs as its code: the script
/// operand of a shell or `source`, the script after a shell's `-c`, or what
/// `eval` or `iex` evaluates.
fn inline_code(tokens: &[String]) -> Option<&str> {
    let word = program(tokens)?;
    let at = tokens.iter().position(|token| std::ptr::eq(token, word))?;
    let args = &tokens[at + 1..];
    let (word, openers): (&str, &[&str]) = match super::http::client_name(word).as_str() {
        "source" | "." => (args.first()?, &["<("]),
        "eval" => (args.first()?, &["$(", "`"]),
        "iex" | "invoke-expression" => (args.first()?, &["(", "$("]),
        shell if super::shell_text::SHELLS.contains(&shell) => {
            match args
                .iter()
                .position(|word| super::shell_text::script_flag(word))
            {
                Some(flag) => (args.get(flag + 1)?, &["$(", "`"]),
                None => {
                    let first = args.iter().find(|word| !word.starts_with('-'));
                    let mut words = first.map(String::as_str).into_iter();
                    let files = run_forms::code(shell, args).files;
                    let substituted = |word: &&str| word.starts_with("<(");
                    (words.by_ref().chain(files).find(substituted)?, &["<("])
                }
            }
        }
        other => (*run_forms::code(other, args).files.first()?, &["<("]),
    };
    openers
        .iter()
        .find_map(|opener| word.strip_prefix(opener))
        .and_then(|code| code.split_whitespace().next())
}
fn download_stdout(
    tokens: &[String],
    budget: &mut RetentionBudget,
) -> Result<bool, ProcessingError> {
    let Some(tokens) = download_command(tokens, budget)? else {
        return Ok(false);
    };
    let artifacts = downloaded_artifacts(&[tokens.to_vec()], false, budget)?;
    if artifacts.iter().any(|(path, _)| path == "-") {
        return Ok(true);
    }
    let client = super::http::client_name(&tokens[0]);
    // A PowerShell web cmdlet passes the response on unless it saves it.
    if matches!(
        client.as_str(),
        "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm"
    ) {
        // Whether the saved file's name is known is another question.
        charge_tokens(tokens, budget)?;
        let request = super::http::request(tokens);
        return Ok(if request.out_files.is_empty() {
            artifacts.is_empty()
        } else {
            request.passes_response_on()
        });
    }
    if client != "curl" {
        return Ok(false);
    }
    charge_tokens(tokens, budget)?;
    // What stderr does says nothing about where stdout goes.
    Ok(artifacts.is_empty()
        && !tokens.iter().any(|token| {
            (token.contains('>') && !token.starts_with("2>"))
                || token.starts_with("--output")
                || token == "--head"
                || token == "--remote-name"
                || curl_options(token).is_some_and(|(flags, ends)| {
                    flags.contains('I') || ends.starts_with(['o', 'O'])
                })
        }))
}
/// The plain ways to give an interpreter its code on standard input.
pub(super) fn consumes_stdin_code(tokens: &[String]) -> bool {
    let known = |name: &str| {
        matches!(
            name,
            "bash" | "sh" | "zsh" | "python" | "python3" | "node" | "perl" | "ruby"
        )
    };
    let Some((name, args)) = interpreter_place(tokens, known) else {
        return false;
    };
    match name.as_str() {
        "bash" | "sh" | "zsh" => {
            args.is_empty()
                || args == ["-"]
                || args == ["-s"]
                || args.first().is_some_and(|s| s == "-s") && args.get(1).is_some_and(|s| s == "--")
        }
        "python" | "python3" | "node" | "perl" | "ruby" => args.is_empty() || args == ["-"],
        "iex" | "invoke-expression" => args.is_empty(),
        "powershell" | "pwsh" => {
            args.len() == 2 && args[0].eq_ignore_ascii_case("-Command") && args[1] == "-"
        }
        _ => false,
    }
}

/// The interpreter a stage starts, one that is `known` or PowerShell's, and its
/// arguments.
fn interpreter_place(
    tokens: &[String],
    known: impl Fn(&str) -> bool,
) -> Option<(String, &[String])> {
    let name = |token: &String| command_word(std::slice::from_ref(token)).to_ascii_lowercase();
    let first = tokens.first()?;
    // A wrapper's options can take values, so any later word may be the program,
    // until one that reads data: `sudo tee /usr/local/bin/node` writes that file.
    // `xargs` hands its input over as arguments, which no program reads as code.
    let at = if command_effect::local_wrapper(first) && super::http::client_name(first) != "xargs" {
        let runs_code = |token: &&String| {
            let name = name(token);
            known(&name)
                || matches!(
                    name.as_str(),
                    "iex" | "invoke-expression" | "powershell" | "pwsh"
                )
        };
        tokens
            .iter()
            .take_while(|token| runs_code(token) || !super::shell_text::reads_data(&name(token)))
            .position(|token| runs_code(&token))?
    } else {
        0
    };
    Some((name(&tokens[at]), &tokens[at + 1..]))
}

fn replay(
    observation: &CanonicalObservationV2,
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<Option<String>, ProcessingError> {
    let Some(time) = observation.occurred_at() else {
        return Ok(None);
    };
    let (fields, recorded_paths) = match &view.replay_basis {
        Some(basis) => (&basis.fields, basis.recorded_paths),
        None => (&view.fields, view.recorded_paths),
    };
    if fields.is_empty() {
        return Ok(None);
    }
    let mut hash = Sha256::new();
    hash.update(b"telltale:action-replay:v1\0");
    let call = observation
        .correlation()
        .call_id()
        .filter(|id| id.origin() == CorrelationOrigin::SourceReported)
        .map(|id| id.value())
        .unwrap_or("");
    for value in [
        observation.source().adapter_type(),
        observation.kind().as_str(),
        observation.stage().as_str(),
        time.as_str(),
        call,
    ] {
        budget.charge(value.len())?;
        frame(&mut hash, value.as_bytes());
    }
    for (field, value) in fields {
        // What the reader found further inside the call's stages stays out of this.
        let value = match recorded_paths {
            Some(recorded) if *field == "file_path" => &value[..recorded],
            _ => value.as_str(),
        };
        if value.is_empty() {
            continue;
        }
        budget.charge(field.len())?;
        frame(&mut hash, field.as_bytes());
        budget.charge(value.len())?;
        frame(&mut hash, value.as_bytes());
    }
    Ok(Some(format!(
        "replay:v1:sha256:{}",
        hex::encode(hash.finalize())
    )))
}

/// The redacted text of observations that are neighbors of several actions, so
/// that each is redacted once and not for every action near it.
#[derive(Default)]
struct NeighborTexts {
    /// By the address of an observation of the source being evaluated.
    texts: BTreeMap<*const CanonicalObservationV2, Option<ContextProjection>>,
    bytes: usize,
}

impl NeighborTexts {
    const MAX_BYTES: usize = 8 * 1024 * 1024;

    fn get(
        &mut self,
        observation: &CanonicalObservationV2,
        options: &ContextOptions,
        budget: &mut RetentionBudget,
    ) -> Result<Option<ContextProjection>, ProcessingError> {
        let key = std::ptr::from_ref(observation);
        if let Some(text) = self.texts.get(&key) {
            return Ok(text.clone());
        }
        let tokenized = budget.tokenized;
        let text = try_project_context(observation, options, tokenized, &mut |bytes| {
            budget.charge(bytes)
        })?;
        if self.bytes > Self::MAX_BYTES {
            *self = Self::default();
        }
        self.bytes +=
            super::retention::ITEM_BYTES + text.as_ref().map_or(0, |(_, text, _)| text.len());
        self.texts.insert(key, text.clone());
        Ok(text)
    }
}

fn context(
    observations: &[&CanonicalObservationV2],
    anchor: usize,
    options: &ContextOptions,
    texts: &mut NeighborTexts,
    budget: &mut RetentionBudget,
) -> Result<Vec<ActionContextEntry>, ProcessingError> {
    let start = anchor.saturating_sub(options.before);
    let end = (anchor + options.after + 1).min(observations.len());
    let mut entries = Vec::new();
    for (index, o) in observations.iter().enumerate().take(end).skip(start) {
        budget.charge(
            o.session_id().map_or(0, |s| s.value().len())
                + observations[anchor]
                    .session_id()
                    .map_or(0, |s| s.value().len()),
        )?;
        if index == anchor
            || o.session_id() != observations[anchor].session_id()
            || o.session_id().is_none()
        {
            continue;
        }
        let Some((kind, text, tool_name)) = texts.get(o, options, budget)? else {
            continue;
        };
        entries.push(ActionContextEntry {
            offset: index as i32 - anchor as i32,
            kind: ActionContextKind::from_projection(kind).ok_or(ProcessingError::Evaluation)?,
            stage: o.stage(),
            occurred_at: o.occurred_at().map(|t| t.as_str().to_owned()),
            tool_name: tool_name.and(match o.body() {
                ObservationBody::Tool(tool) => tool.name().map(terminal_tool_label),
                _ => None,
            }),
            redacted_text: text,
        });
    }
    Ok(entries)
}

/// Pure privacy projector usable by local investigation without opening a path.
pub fn project_context(
    o: &CanonicalObservationV2,
    options: &ContextOptions,
) -> Option<ContextProjection> {
    // Charging nothing cannot fail.
    match try_project_context::<std::convert::Infallible>(o, options, false, &mut |_| Ok(())) {
        Ok(projection) => projection,
        Err(never) => match never {},
    }
}

type ContextProjection = (&'static str, String, Option<String>);

fn try_project_context<E>(
    o: &CanonicalObservationV2,
    options: &ContextOptions,
    tokenized: bool,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Option<ContextProjection>, E> {
    let Some((kind, text, tool)) = context_text(o, options, charge)? else {
        return Ok(None);
    };
    let text = sanitized_context(&text, tokenized, charge)?;
    Ok(Some((kind, text, tool)))
}

/// A neighbor's text as a record shows it.
fn sanitized_context<E>(
    text: &str,
    tokenized: bool,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    super::tokenization::sanitized(tokenized, text, &mut |text| {
        PrivacySanitizer::try_sanitize_record_text(text, charge)
    })
}

/// [`try_project_context`] before its text is sanitized.
fn context_text<E>(
    o: &CanonicalObservationV2,
    options: &ContextOptions,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Option<ContextProjection>, E> {
    if o.source().ingestion_mode() == IngestionMode::Import {
        return Ok(None);
    }
    let (kind, text, tool) = match o.body() {
        ObservationBody::Message(message) => {
            let kind = match message.role() {
                // What a command printed is a tool result, which is never shown.
                Some(MessageRole::User) if message.is_harness_output() => return Ok(None),
                Some(MessageRole::User) if options.user_text => "user_message",
                Some(MessageRole::Assistant) if options.assistant_text => "assistant_message",
                _ => return Ok(None),
            };
            let parts = message
                .content()
                .and_then(string)
                .into_iter()
                .chain(
                    message
                        .content_parts()
                        .iter()
                        .filter(|p| p.kind() == ContentPartKind::Text)
                        .filter_map(|p| string(p.value())),
                )
                .collect::<Vec<_>>();
            for text in &parts {
                charge(text.len())?;
            }
            let text = parts.join("\n");
            (kind, text, None)
        }
        ObservationBody::Tool(tool)
            if options.tool_arguments
                && matches!(
                    o.stage(),
                    ObservationStage::ToolProposed
                        | ObservationStage::ToolRequested
                        | ObservationStage::ToolExecutionStarted
                        | ObservationStage::ToolExecutionCompleted
                ) =>
        {
            charge(o.retained_byte_len())?;
            let Some(text) = tool
                .arguments()
                .and_then(|v| canonical_identity_json(v).ok())
                .and_then(|v| String::from_utf8(v).ok())
                .or_else(|| tool.searchable_arguments().map(str::to_owned))
            else {
                return Ok(None);
            };
            if let Some(name) = tool.name() {
                charge(name.len())?;
            }
            (
                "tool_call",
                text,
                tool.name().map(|s| terminal_identifier("tool", s)),
            )
        }
        _ => return Ok(None),
    };
    charge(text.len())?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some((kind, text, tool)))
}

/// Retention accounting only. The public DTOs are not wire formats; these
/// private mirrors preserve the exact encoded length the budget always charged.
#[derive(Serialize)]
struct EncodedCanonicalFinding<'a> {
    finding_id: &'a str,
    signal_ids: &'a [String],
    observation_ids: &'a [String],
    detector_id: &'a str,
    finding_kind: &'a str,
    category: &'a str,
    severity: &'static str,
    risk_points: Option<u8>,
}
impl<'a> From<&'a CanonicalActionFinding> for EncodedCanonicalFinding<'a> {
    fn from(f: &'a CanonicalActionFinding) -> Self {
        Self {
            finding_id: &f.finding_id,
            signal_ids: &f.signal_ids,
            observation_ids: &f.observation_ids,
            detector_id: &f.detector_id,
            finding_kind: &f.finding_kind,
            category: &f.category,
            severity: f.severity.as_str(),
            risk_points: f.risk_points,
        }
    }
}

#[derive(Serialize)]
struct EncodedContribution<'a> {
    id: &'a str,
    points: u64,
    contribution_type: RiskContributionType,
    rationale: &'a str,
}

#[derive(Serialize)]
struct EncodedEvidence<'a> {
    field: &'a str,
    rule_id: &'a str,
    redacted_value: &'a str,
    highlight: Option<EncodedHighlight>,
    elided_before: bool,
    elided_after: bool,
}

#[derive(Serialize)]
struct EncodedHighlight {
    start: usize,
    end: usize,
}

#[derive(Serialize)]
struct EncodedContext<'a> {
    offset: i32,
    kind: &'static str,
    occurred_at: Option<&'a str>,
    tool_name: Option<&'a str>,
    redacted_text: &'a str,
}

#[derive(Serialize)]
struct EncodedActionFinding<'a> {
    canonical_findings: Vec<EncodedCanonicalFinding<'a>>,
    coordinate: &'a str,
    finding_kind: &'static str,
    severity: &'static str,
    supporting_observation_ids: &'a [String],
    detector_kind: &'a str,
    observation_id: &'a str,
    kind: &'static str,
    stage: &'static str,
    tool_name: Option<&'a str>,
    session_id: Option<&'a str>,
    timeline_index: usize,
    occurred_at: Option<&'a str>,
    replay_identity: Option<&'a str>,
    rule_ids: &'a [String],
    categories: &'a [String],
    promotion_score: u64,
    contributions: Vec<EncodedContribution<'a>>,
    evidence: Vec<EncodedEvidence<'a>>,
    context: Vec<EncodedContext<'a>>,
}
impl<'a> From<&'a ActionFinding> for EncodedActionFinding<'a> {
    fn from(a: &'a ActionFinding) -> Self {
        Self {
            canonical_findings: a.canonical_findings.iter().map(Into::into).collect(),
            coordinate: a.coordinate.as_str(),
            finding_kind: a.finding_kind.as_str(),
            severity: a.severity.as_str(),
            supporting_observation_ids: &a.supporting_observation_ids,
            detector_kind: &a.detector_kind,
            observation_id: &a.observation_id,
            kind: a.kind.as_str(),
            stage: a.stage.as_str(),
            tool_name: a.tool_name.as_deref(),
            session_id: a.session_id.as_deref(),
            timeline_index: a.timeline_index,
            occurred_at: a.occurred_at.as_deref(),
            replay_identity: a.replay_identity.as_ref().map(ReplayIdentity::as_str),
            rule_ids: &a.rule_ids,
            categories: &a.categories,
            promotion_score: a.promotion_score,
            contributions: a
                .contributions
                .iter()
                .map(|c| EncodedContribution {
                    id: &c.id,
                    points: c.points,
                    contribution_type: c.contribution_type,
                    rationale: &c.rationale,
                })
                .collect(),
            evidence: a
                .evidence
                .iter()
                .map(|e| EncodedEvidence {
                    field: &e.field,
                    rule_id: &e.rule_id,
                    redacted_value: &e.redacted_value,
                    highlight: e.highlight.as_ref().map(|range| EncodedHighlight {
                        start: range.start,
                        end: range.end,
                    }),
                    elided_before: e.elided_before,
                    elided_after: e.elided_after,
                })
                .collect(),
            context: a
                .context
                .iter()
                .map(|c| EncodedContext {
                    offset: c.offset,
                    kind: c.kind.as_str(),
                    occurred_at: c.occurred_at.as_deref(),
                    tool_name: c.tool_name.as_deref(),
                    redacted_text: &c.redacted_text,
                })
                .collect(),
        }
    }
}

/// The finding as the retention accounting encodes it, for the tokenized
/// output check. Destination facts hold only listed ASCII entries.
pub(super) fn encoded_finding(action: &ActionFinding) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&EncodedActionFinding::from(action))
}

fn encoded_len(value: &impl Serialize) -> Result<usize, ProcessingError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|_| ProcessingError::Evaluation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// A rationale is redacted the first time and copied after that, and each
    /// charge is for what was done.
    #[test]
    fn a_rationale_is_redacted_once_and_charged_for_what_is_read() {
        let used = |budget: &RetentionBudget| budget.work_bytes.load(Ordering::Relaxed);
        for text in ["A synthetic rationale.", &"synthetic ".repeat(20)] {
            let rationales = Rationales::default();
            let mut budget = RetentionBudget::new();
            let first = rationales.redacted(text, &mut budget).unwrap();
            assert_eq!(first, redact(text, &mut RetentionBudget::new()).unwrap());
            let redacting = used(&budget);
            assert!(redacting > 8 * text.len(), "redaction reads it many times");
            for _ in 0..100 {
                assert_eq!(rationales.redacted(text, &mut budget).unwrap(), first);
            }
            assert_eq!(
                used(&budget) - redacting,
                100 * (text.len() + first.len()),
                "a later use only looks it up and copies it"
            );
        }
    }
}
