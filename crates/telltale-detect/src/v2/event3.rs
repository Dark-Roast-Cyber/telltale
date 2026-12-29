//! Event3 compatibility adapter for canonical evaluation output. No source
//! access, legacy records, detector reruns, allowlisting, persistence, or custom
//! serialization.

use super::retention::{self, Level};
use super::rule_v1::{RuleV1MatchEvidence, RuleV1SessionEvaluation, SHELL_RULE};
use super::session::{
    CanonicalSessionEvaluation, CanonicalSourceEvaluation, EvaluationCompletion, OutputOmissions,
    ProcessingError,
};
use super::{DetectionError, DetectorResult};
use std::collections::{BTreeMap, BTreeSet};
use telltale_rules::process_chain::{
    CompiledCorrelationRule, ProcessChainDetection, ProcessObservation,
};
use telltale_schema::event::{
    DetectionEventInput, EVIDENCE_OMITTED_FIELD, Event, Evidence, ProcessChainEventInput,
    ProcessContext, TimelineAnchor, canonicalize_timeline_anchors, detection_event, evidence_hash,
    is_canonical_sha256_hex, process_chain_event, terminal_identifier,
};
use telltale_schema::observation::{
    CanonicalObservationV2, CorrelationId, CorrelationOrigin, ObservationBody,
};
use telltale_schema::scoring::{RiskContribution, RiskContributionType};

/// Projection-only identity and optional *reported* metadata. No filesystem path
/// is accepted. The hash identifies the acquired artifact, never grouping scope.
pub struct Event3CompatibilityContext<'a> {
    pub source_path_hash: &'a str,
    pub sessions: &'a [Event3SessionMetadata<'a>],
    /// Severity bands for every projected event.
    pub risk_thresholds: telltale_schema::scoring::RiskThresholds,
}

/// Caller-attested metadata is scoped to the exact canonical session, including
/// identity origin. No first-value propagation between unrelated sessions.
pub struct Event3SessionMetadata<'a> {
    pub session_id: &'a CorrelationId,
    pub agent: Option<&'a str>,
    pub model: Option<&'a str>,
    pub provider: Option<&'a str>,
}

/// Success is operational completion, not permission to persist a cursor.
/// The caller must still durably persist required output before committing progress.
pub struct ProjectedSource {
    pub events: Vec<Event>,
    /// Embedding projection input. Not a supported detector or host API.
    #[doc(hidden)]
    pub occurrences: Vec<ProjectedOccurrence>,
    /// Embedding projection input: session action findings in evaluation order,
    /// each linked to the event projected for it. Not a host API.
    #[doc(hidden)]
    pub action_findings: Vec<super::ActionFinding>,
    pub completion: EvaluationCompletion,
    /// What the source matched but does not show.
    pub omissions: OutputOmissions,
    /// Every match behind each detection event.
    pub detection_matches: Vec<DetectionMatches>,
}

/// Every match behind one detection event, for telling whether they changed
/// since an earlier scan when either event shows only some of them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct DetectionMatches {
    /// The [`Event::event_id`] of the detection.
    pub event_id: String,
    /// Whether the event shows only some because the source or the event passed
    /// a bound that would otherwise fail it.
    pub limited: bool,
    /// A digest over every match of each rule, by rule ID.
    pub rule_digests: BTreeMap<String, String>,
    /// What the event shows: a hash for each match, of its rule, its observation,
    /// the time and the matched fields before redaction, and one for each link of
    /// a chain of which it shows every step. A match in a later record of a call that
    /// only repeats one in its request, as the event shows, has none of its own. A
    /// match of the shell rule is left out
    /// unless it alone shows a command's text. Without `shows_all` these are the
    /// ones that are known.
    pub shown: Vec<[u8; 16]>,
    /// The matches among them, by their rule. Links are left out.
    pub shown_by: BTreeMap<String, Vec<[u8; 16]>>,
    /// Whether the detection rests on nothing else. An event that leaves out
    /// evidence or a step of a link does, and so does one with matches past the
    /// first thousand of a rule, without a time, or in a chain that needs no link.
    pub shows_all: bool,
}

/// Projection input for the core embedding facade, not a detector or host API.
#[doc(hidden)]
pub struct ProjectedOccurrence {
    pub observation_id: String,
    pub finding_index: usize,
    pub session_id: String,
    pub timeline_index: Option<usize>,
    pub occurred_at: Option<String>,
    pub rule_ids: Vec<String>,
    pub categories: Vec<String>,
    /// Selector-derived field names; empty for process/correlation findings.
    pub evidence_fields: Vec<String>,
}

pub(crate) type ProcessResultKey = (String, Vec<String>, Option<String>);
pub(crate) fn process_result_key(result: &DetectorResult) -> ProcessResultKey {
    (
        result.detector().id().to_owned(),
        result.observation_ids().to_vec(),
        result.dedupe_key().map(str::to_owned),
    )
}

/// Matcher-derived Event3 material only, not a new semantic record or a Process
/// observation. No Debug implementation: internal Event3 context may be private.
#[derive(Clone)]
pub(crate) struct ProcessProjection {
    process: ProcessContext,
    detection_class: String,
    signal_type: String,
    analytic_intent: String,
    reason: String,
    event_time: Option<String>,
    tool_name: Option<String>,
    occurrences: Vec<(String, usize)>,
    supporting: Vec<ProcessResultKey>,
    variants: Vec<ProcessContext>,
    supporting_steps: Vec<String>,
    pub(crate) repeat_count: Option<u64>,
    /// Variants of the occurrence that the event does not show.
    pub(crate) omitted_variants: usize,
}

impl ProcessProjection {
    /// The text it holds, about.
    pub(crate) fn text_bytes(&self) -> usize {
        let process = &self.process;
        let texts = [
            &process.source_process_path,
            &process.source_process_command_line,
            &process.target_process_path,
            &process.target_process_command_line,
            &process.parent_process_path,
        ];
        let texts = texts.into_iter().flatten().map(String::len);
        self.reason.len() + texts.sum::<usize>()
    }

    /// Puts its observation at another place of the session.
    pub(crate) fn move_to(&mut self, occurrence: usize) {
        for (_, place) in &mut self.occurrences {
            *place = occurrence;
        }
    }

    pub(crate) fn atomic(
        input: &ProcessObservation,
        detection: &ProcessChainDetection,
        observation: &CanonicalObservationV2,
        occurrence: usize,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<Self, DetectionError> {
        budget
            .charge(
                input
                    .parent
                    .name
                    .len()
                    .saturating_add(input.child.name.len())
                    .saturating_add(
                        input
                            .grandparent
                            .as_ref()
                            .map_or(0, |parent| parent.name.len()),
                    ),
            )
            .map_err(|_| DetectionError::InvalidBounds)?;
        let tokenized = budget.tokenized;
        let mut redact = |text: &str| {
            super::tokenization::sanitized(tokenized, text, &mut |text| {
                telltale_schema::event::PrivacySanitizer::try_sanitize(
                    telltale_schema::event::SanitizationContext::Evidence,
                    text,
                    &mut |bytes| budget.charge(bytes),
                )
            })
            .map_err(|_| DetectionError::InvalidBounds)
        };
        // A POSIX command shows no parent process, so only standalone
        // indicators match it. Event 3.0 requires a source process name; the
        // parent is reported as unknown (and stays inferred), never invented.
        let source_process_name = Some(input.parent.normalized_name())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| UNKNOWN_SOURCE_PROCESS.to_owned());
        let source_process_path = input.parent.path.as_deref().map(&mut redact).transpose()?;
        let source_process_command_line = input
            .parent
            .command_line
            .as_deref()
            .map(&mut redact)
            .transpose()?;
        let target_process_name = input.child.normalized_name();
        let target_process_path = input.child.path.as_deref().map(&mut redact).transpose()?;
        let target_process_command_line = input
            .child
            .command_line
            .as_deref()
            .map(&mut redact)
            .transpose()?;
        let parent_process_name = input
            .grandparent
            .as_ref()
            .map(|p| p.normalized_name())
            .filter(|name| !name.is_empty());
        let parent_process_path = input
            .grandparent
            .as_ref()
            .and_then(|p| p.path.as_deref())
            .map(&mut redact)
            .transpose()?;
        let event_time = observation.occurred_at().map(|t| t.as_str());
        let tool_name = match observation.body() {
            ObservationBody::Tool(tool) => tool.name(),
            _ => None,
        };
        let strings = [
            Some(source_process_name.as_str()),
            source_process_path.as_deref(),
            source_process_command_line.as_deref(),
            Some(target_process_name.as_str()),
            target_process_path.as_deref(),
            target_process_command_line.as_deref(),
            parent_process_name.as_deref(),
            parent_process_path.as_deref(),
            Some(observation.observation_id()),
            Some(detection.rule_name.as_str()),
            Some(detection.detection_class.as_str()),
            Some(detection.signal_type.as_str()),
            Some(detection.analytic_intent.as_str()),
            Some(detection.detection_reason.as_str()),
            Some(detection.dedup_key.as_str()),
            Some(detection.severity.as_str()),
            detection.risk_adjustment.as_deref(),
            event_time,
            tool_name,
        ];
        let mut bytes = retained_text_bytes(strings.into_iter().flatten())?;
        bytes = add_text_list_bytes(bytes, &detection.secondary_rule_ids)?;
        bytes = add_text_list_bytes(bytes, &detection.investigation_fields)?;
        bytes = add_text_list_bytes(bytes, &detection.falsepositives)?;
        budget
            .consume(
                2,
                bytes
                    .checked_add(observation.observation_id().len())
                    .ok_or(DetectionError::InvalidBounds)?,
            )
            .map_err(|_| DetectionError::InvalidBounds)?;
        Ok(Self {
            process: ProcessContext {
                host: None,
                user: None,
                source_process_name,
                source_process_path,
                source_process_id: None,
                source_process_command_line,
                target_process_name,
                target_process_path,
                target_process_id: None,
                target_process_command_line,
                parent_process_name,
                parent_process_path,
                source_event_id: Some(observation.observation_id().to_owned()),
                source_process_inferred: input.parent_inferred,
                rule_name: detection.rule_name.clone(),
                secondary_rule_ids: detection.secondary_rule_ids.clone(),
                investigation_fields: detection.investigation_fields.clone(),
                falsepositives: detection.falsepositives.clone(),
                dedup_key: detection.dedup_key.clone(),
                suppression_window_seconds: detection.suppression_window_seconds,
                rule_severity: detection.severity.clone(),
                risk_adjustment: detection.risk_adjustment.clone(),
            },
            detection_class: detection.detection_class.clone(),
            signal_type: detection.signal_type.clone(),
            analytic_intent: detection.analytic_intent.clone(),
            reason: detection.detection_reason.clone(),
            event_time: event_time.map(str::to_owned),
            tool_name: tool_name.map(str::to_owned),
            occurrences: vec![(observation.observation_id().to_owned(), occurrence)],
            supporting: Vec::new(),
            variants: Vec::new(),
            supporting_steps: Vec::new(),
            repeat_count: None,
            omitted_variants: 0,
        })
    }

    pub(crate) fn correlation(
        rule: &CompiledCorrelationRule,
        matched: &[(ProcessResultKey, &Self)],
        capped: bool,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<Self, DetectionError> {
        let first = matched.first().ok_or(DetectionError::RuntimeEvaluation)?.1;
        let last = matched.last().ok_or(DetectionError::RuntimeEvaluation)?.1;
        let mut bytes = retained_text_bytes([
            first.process.source_process_name.as_str(),
            last.process.target_process_name.as_str(),
            rule.title.as_str(),
            rule.id.as_str(),
            rule.severity.as_str(),
            rule.detection_class.as_str(),
            rule.analytic_intent.as_str(),
            rule.reason.as_str(),
        ])?;
        bytes = add_text_list_bytes(bytes, &rule.falsepositives)?;
        let mut association_count = 0usize;
        for (key, projection) in matched {
            association_count = association_count
                .checked_add(projection.occurrences.len())
                .ok_or(DetectionError::InvalidBounds)?;
            bytes = bytes
                .checked_add(retained_text_bytes(
                    projection.occurrences.iter().map(|(id, _)| id.as_str()),
                )?)
                .ok_or(DetectionError::InvalidBounds)?;
            bytes = bytes
                .checked_add(retained_text_bytes(
                    std::iter::once(key.0.as_str())
                        .chain(key.1.iter().map(String::as_str))
                        .chain(key.2.as_deref())
                        .chain([
                            projection.process.source_process_name.as_str(),
                            projection.process.target_process_name.as_str(),
                        ]),
                )?)
                .ok_or(DetectionError::InvalidBounds)?;
            let step_len = key
                .1
                .iter()
                .map(String::len)
                .try_fold(0usize, |count, next| count.checked_add(next))
                .ok_or(DetectionError::InvalidBounds)?
                .checked_add(key.1.len().saturating_sub(1))
                .and_then(|value| value.checked_add(6))
                .and_then(|value| value.checked_add(projection.process.source_process_name.len()))
                .and_then(|value| value.checked_add(projection.process.target_process_name.len()))
                .ok_or(DetectionError::InvalidBounds)?;
            if step_len > super::session::MAX_COMPATIBILITY_STRING_BYTES {
                return Err(DetectionError::InvalidBounds);
            }
            bytes = bytes
                .checked_add(step_len)
                .ok_or(DetectionError::InvalidBounds)?;
        }
        if capped {
            bytes = bytes
                .checked_add("per-entity correlation risk cap reached".len())
                .ok_or(DetectionError::InvalidBounds)?;
        }
        bytes = bytes
            .checked_add(retained_text_bytes(last.event_time.as_deref())?)
            .ok_or(DetectionError::InvalidBounds)?;
        budget
            .consume(
                matched
                    .len()
                    .checked_add(1)
                    .and_then(|items| items.checked_add(association_count))
                    .ok_or(DetectionError::InvalidBounds)?,
                bytes,
            )
            .map_err(|_| DetectionError::InvalidBounds)?;
        let mut supporting_steps = Vec::with_capacity(matched.len());
        for (key, projection) in matched {
            supporting_steps.push(format!(
                "{}: {} -> {}",
                key.1.join(","),
                projection.process.source_process_name,
                projection.process.target_process_name
            ));
        }
        Ok(Self {
            process: ProcessContext {
                host: None,
                user: None,
                source_process_name: first.process.source_process_name.clone(),
                source_process_path: None,
                source_process_id: None,
                source_process_command_line: None,
                target_process_name: last.process.target_process_name.clone(),
                target_process_path: None,
                target_process_id: None,
                target_process_command_line: None,
                parent_process_name: None,
                parent_process_path: None,
                source_event_id: None,
                source_process_inferred: matched
                    .iter()
                    .any(|(_, p)| p.process.source_process_inferred),
                rule_name: rule.title.clone(),
                secondary_rule_ids: matched.iter().map(|(key, _)| key.0.clone()).collect(),
                investigation_fields: Vec::new(),
                falsepositives: rule.falsepositives.clone(),
                dedup_key: format!("correlation:{}", rule.id),
                suppression_window_seconds: rule.window_seconds,
                rule_severity: rule.severity.clone(),
                risk_adjustment: capped
                    .then(|| "per-entity correlation risk cap reached".to_owned()),
            },
            detection_class: rule.detection_class.clone(),
            signal_type: "correlation".to_owned(),
            analytic_intent: rule.analytic_intent.clone(),
            reason: rule.reason.clone(),
            event_time: last.event_time.clone(),
            tool_name: None,
            occurrences: matched
                .iter()
                .flat_map(|(_, p)| p.occurrences.iter().cloned())
                .collect(),
            supporting: matched.iter().map(|(key, _)| key.clone()).collect(),
            variants: Vec::new(),
            supporting_steps,
            repeat_count: None,
            omitted_variants: 0,
        })
    }

    pub(crate) fn retain_variant(
        &mut self,
        variant: &Self,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<(), DetectionError> {
        let bytes = process_context_bytes(&variant.process)?;
        let associations = variant
            .occurrences
            .iter()
            .filter(|association| !self.occurrences.contains(association));
        let association_bytes =
            retained_text_bytes(associations.clone().map(|(id, _)| id.as_str()))?;
        budget
            .consume(
                associations
                    .clone()
                    .count()
                    .checked_add(1)
                    .ok_or(DetectionError::InvalidBounds)?,
                bytes
                    .checked_add(association_bytes)
                    .ok_or(DetectionError::InvalidBounds)?,
            )
            .map_err(|_| DetectionError::InvalidBounds)?;
        let associations = associations.cloned().collect::<Vec<_>>();
        self.occurrences.extend(associations);
        self.variants.push(variant.process.clone());
        Ok(())
    }

    /// Whether an event of a source that shows less has room for a variant after
    /// the first `shown`.
    fn has_room_after(&self, shown: usize) -> bool {
        let bytes = self.variants[..shown]
            .iter()
            .map(|variant| process_context_bytes(variant).unwrap_or(usize::MAX))
            .fold(0usize, usize::saturating_add);
        shown < MAX_SHOWN_VARIANTS && bytes < MAX_SHOWN_VARIANT_BYTES
    }

    /// Whether such an event has room for another variant.
    pub(crate) fn has_room_for_variants(&self) -> bool {
        self.has_room_after(self.variants.len())
    }

    /// The variants its event shows, and how many it leaves out.
    fn shown_variants(&self, limited: bool) -> (&[ProcessContext], usize) {
        let shown = if limited {
            (0..self.variants.len())
                .find(|shown| !self.has_room_after(*shown))
                .unwrap_or(self.variants.len())
        } else {
            self.variants.len()
        };
        let left_out = self.variants.len() - shown;
        (&self.variants[..shown], self.omitted_variants + left_out)
    }

    pub(crate) fn consume_clone_budget(
        &self,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<(), DetectionError> {
        let mut bytes = process_context_bytes(&self.process)?;
        bytes = bytes
            .checked_add(retained_text_bytes(
                [
                    self.detection_class.as_str(),
                    self.signal_type.as_str(),
                    self.analytic_intent.as_str(),
                    self.reason.as_str(),
                ]
                .into_iter()
                .chain(self.event_time.as_deref())
                .chain(self.tool_name.as_deref())
                .chain(self.supporting_steps.iter().map(String::as_str)),
            )?)
            .ok_or(DetectionError::InvalidBounds)?;
        for variant in &self.variants {
            bytes = bytes
                .checked_add(process_context_bytes(variant)?)
                .ok_or(DetectionError::InvalidBounds)?;
        }
        bytes = bytes
            .checked_add(retained_text_bytes(
                self.occurrences.iter().map(|(id, _)| id.as_str()),
            )?)
            .ok_or(DetectionError::InvalidBounds)?;
        for key in &self.supporting {
            bytes = bytes
                .checked_add(retained_text_bytes(
                    std::iter::once(key.0.as_str())
                        .chain(key.1.iter().map(String::as_str))
                        .chain(key.2.as_deref()),
                )?)
                .ok_or(DetectionError::InvalidBounds)?;
        }
        budget
            .consume(self.occurrences.len(), bytes)
            .map_err(|_| DetectionError::InvalidBounds)
    }
}

fn retained_text_bytes<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Result<usize, DetectionError> {
    let mut bytes = 0usize;
    for value in values {
        super::session::RetentionBudget::validate_text(value)
            .map_err(|_| DetectionError::InvalidBounds)?;
        bytes = bytes
            .checked_add(value.len())
            .ok_or(DetectionError::InvalidBounds)?;
    }
    Ok(bytes)
}

fn add_text_list_bytes(bytes: usize, values: &[String]) -> Result<usize, DetectionError> {
    bytes
        .checked_add(retained_text_bytes(values.iter().map(String::as_str))?)
        .ok_or(DetectionError::InvalidBounds)
}

fn process_context_bytes(process: &ProcessContext) -> Result<usize, DetectionError> {
    let mut bytes = retained_text_bytes(
        [
            process.host.as_deref(),
            process.user.as_deref(),
            Some(process.source_process_name.as_str()),
            process.source_process_path.as_deref(),
            process.source_process_command_line.as_deref(),
            Some(process.target_process_name.as_str()),
            process.target_process_path.as_deref(),
            process.target_process_command_line.as_deref(),
            process.parent_process_name.as_deref(),
            process.parent_process_path.as_deref(),
            process.source_event_id.as_deref(),
            Some(process.rule_name.as_str()),
            Some(process.dedup_key.as_str()),
            Some(process.rule_severity.as_str()),
            process.risk_adjustment.as_deref(),
        ]
        .into_iter()
        .flatten(),
    )?;
    bytes = add_text_list_bytes(bytes, &process.secondary_rule_ids)?;
    bytes = add_text_list_bytes(bytes, &process.investigation_fields)?;
    add_text_list_bytes(bytes, &process.falsepositives)
}

fn evidence(
    field: &str,
    value: &str,
    rule_id: &str,
    budget: &mut super::session::RetentionBudget,
) -> Result<Evidence, ProcessingError> {
    let tokenized = budget.tokenized;
    let redacted_value = super::tokenization::sanitized(tokenized, value, &mut |text| {
        telltale_schema::event::PrivacySanitizer::try_sanitize_event3_evidence(
            telltale_schema::event::SanitizationContext::Evidence,
            text,
            &mut |bytes| budget.charge(bytes),
        )
    })?;
    budget.charge(value.len())?;
    let hash = evidence_hash(value);
    budget.charge(field.len().saturating_add(rule_id.len()))?;
    Ok(Evidence {
        field: field.to_owned(),
        redacted_value,
        hash: Some(hash),
        rule_id: Some(rule_id.to_owned()),
    })
}

/// The level the whole source shows evidence at.
fn source_level(
    evaluation: &CanonicalSourceEvaluation,
    budget: &super::session::RetentionBudget,
) -> Level {
    let groups = evaluation
        .sessions
        .iter()
        .flat_map(|session| session.rules.groups())
        .collect::<Vec<_>>();
    retention::fit(&groups, budget.kept_matches())
}

/// Matcher variants, and their text, that an event shows beside its first match
/// once a source shows less.
pub(crate) const MAX_SHOWN_VARIANTS: usize = 64;
const MAX_SHOWN_VARIANT_BYTES: usize = 16 * 1024;

/// Source process name for a process-chain detection whose parent the
/// command line does not show.
const UNKNOWN_SOURCE_PROCESS: &str = "unknown";

/// All-or-nothing projection. Optional metadata is caller-attested compatibility
/// context, not inferred from client labels or arbitrary tool arguments.
pub fn project_event3(
    evaluation: &CanonicalSourceEvaluation,
    context: &Event3CompatibilityContext<'_>,
) -> Result<ProjectedSource, ProcessingError> {
    if !is_canonical_sha256_hex(context.source_path_hash) {
        return Err(ProcessingError::Projection);
    }
    let evaluation_keys = evaluation
        .sessions
        .iter()
        .filter_map(|session| session.session_id.as_ref())
        .map(correlation_key)
        .collect::<BTreeSet<_>>();
    let mut evaluation_visible = BTreeMap::<&str, BTreeSet<u8>>::new();
    for session in &evaluation.sessions {
        if let Some(id) = session.session_id.as_ref() {
            evaluation_visible
                .entry(id.value())
                .or_default()
                .insert(correlation_key(id).0);
        }
    }
    let mut metadata_index = BTreeMap::new();
    let mut metadata_values = BTreeSet::new();
    let mut budget = super::session::RetentionBudget::within_bounds(
        evaluation.work_bytes.clone(),
        evaluation.bounds,
    );
    budget.tokenized = evaluation.tokenized;
    // A source without work left reports on an account of its own. It has no
    // share here: the projection reads only what was retained, which is bounded.
    budget.accounts = evaluation.shows_what_it_scored;
    for metadata in context.sessions {
        super::session::RetentionBudget::validate_text(metadata.session_id.value())?;
        for value in [metadata.agent, metadata.model, metadata.provider]
            .into_iter()
            .flatten()
        {
            super::session::RetentionBudget::validate_text(value)?;
        }
        let key = correlation_key(metadata.session_id);
        let metadata_bytes = projection_text_bytes(
            std::iter::once(metadata.session_id.value())
                .chain(metadata.agent)
                .chain(metadata.model)
                .chain(metadata.provider),
        )?;
        budget.consume(1, metadata_bytes)?;
        let event3_ambiguous = evaluation_visible
            .get(metadata.session_id.value())
            .is_none_or(|origins| origins.len() != 1);
        if event3_ambiguous
            || !evaluation_keys.contains(&key)
            || metadata_index
                .insert((key.0, key.1.to_owned()), metadata)
                .is_some()
            || !metadata_values.insert(metadata.session_id.value())
        {
            return Err(ProcessingError::Projection);
        }
    }
    let metadata_only = budget.retained();
    // The source shows less when it retained less or when what it retained
    // passes the projection's own bounds.
    let mut level = evaluation
        .sessions
        .iter()
        .flat_map(|session| session.rules.detectors())
        .any(|rule| rule.omitted_evidence() > 0)
        .then(|| source_level(evaluation, &budget));
    if evaluation.chains_limited {
        budget.limit_chains();
    }
    if level.is_none()
        && let Err(error) = validate_projection_budget(
            evaluation,
            context,
            &metadata_index,
            [None, None],
            &mut budget,
        )
    {
        if error != ProcessingError::Bounds || !evaluation.limits_output {
            return Err(error);
        }
        level = Some(source_level(evaluation, &budget));
        budget.recount(metadata_only);
    }
    let mut chains = None;
    if level.is_some() {
        budget.limit_output();
        let selected = budget.chains_limited();
        let validate = |chains, budget: &mut super::session::RetentionBudget| {
            validate_projection_budget(
                evaluation,
                context,
                &metadata_index,
                [level, chains],
                budget,
            )
        };
        if let Err(error) = validate(None, &mut budget) {
            // Together the process chains pass what they may take.
            if selected || !budget.chains_limited() {
                return Err(error);
            }
            let sessions = evaluation.sessions.iter();
            let levels = sessions.filter_map(|session| session.processes.as_ref());
            chains = Some(budget.chain_level(levels.flat_map(|chains| chains.levels())));
            budget.recount(metadata_only);
            validate(chains, &mut budget)?;
        }
    }
    let mut events = Vec::new();
    let mut occurrences = Vec::new();
    let mut action_findings = Vec::new();
    let mut omissions = evaluation.omissions;
    let mut detection_matches = Vec::new();
    for session in &evaluation.sessions {
        // Process events by the native finding ID their action findings carry.
        // It covers the full result identity, including the dedupe key that
        // separates same-rule variants on one observation.
        let mut process_events = BTreeMap::<String, Vec<usize>>::new();
        let metadata_context = session.session_id.as_ref().and_then(|id| {
            metadata_index
                .get(&(correlation_key(id).0, id.value().to_owned()))
                .copied()
        });
        let agent = metadata_context.and_then(|m| m.agent).map(str::to_owned);
        let model = metadata_context.and_then(|m| m.model).map(str::to_owned);
        let provider = metadata_context.and_then(|m| m.provider).map(str::to_owned);
        let session_id = session.session_id.as_ref().map(|s| s.value());
        let mut ordinary_detection = None;
        let mut session_occurrences = Vec::new();
        if !session.rules.effective_rule_ids().is_empty() {
            let shared = SharedFields {
                evaluation,
                context,
                session,
                session_id: session_id.ok_or(ProcessingError::Projection)?,
                metadata: metadata_context,
            };
            // Only a session with matches to leave out shows less.
            let level = level.filter(|level| {
                session
                    .rules
                    .detectors()
                    .iter()
                    .any(|rule| rule.omitted_evidence() > 0 || !rule.group().keeps_all(*level))
            });
            let mut detection = rule_detection(&shared, level, &mut budget);
            let mut limited = level.is_some();
            // Its anchors alone do not fit one event.
            if !limited
                && evaluation.limits_output
                && matches!(detection, Err(ProcessingError::Projection))
            {
                limited = true;
                let groups = session.rules.groups().collect::<Vec<_>>();
                detection = rule_detection(&shared, Some(retention::whole(&groups)), &mut budget);
            }
            let event;
            (event, session_occurrences) = detection?;
            omissions.evidence_matches += session
                .rules
                .groups()
                .map(|group| group.matches)
                .sum::<usize>()
                .saturating_sub(shown_matches(&event, &session.rules));
            let (all_shown, shows_all) = shown_ids(&event, &session.rules);
            let mut shown = Vec::with_capacity(all_shown.len());
            let mut shown_by = BTreeMap::<_, Vec<_>>::new();
            for (rule, id) in all_shown {
                shown.push(id);
                if let Some(rule) = rule {
                    shown_by.entry(rule.to_owned()).or_default().push(id);
                }
            }
            detection_matches.push(DetectionMatches {
                event_id: event.event_id.clone(),
                limited,
                rule_digests: session
                    .rules
                    .detectors()
                    .iter()
                    .filter(|rule| rule.group().matches > 0)
                    .map(|rule| (rule.detector_id().to_owned(), rule.digest().to_owned()))
                    .collect(),
                shown,
                shown_by,
                shows_all,
            });
            ordinary_detection = Some(event);
        }
        if let Some(processes) = &session.processes {
            let mut projected_ids = BTreeMap::new();
            omissions.process_events +=
                processes.results().len() - processes.projections(chains).count();
            for (result, projection) in processes.projections(chains) {
                let session_id = session_id.ok_or(ProcessingError::Projection)?;
                let key = process_result_key(result);
                let projection = projection.ok_or(ProcessingError::Projection)?;
                let (variants, omitted_variants) =
                    projection.shown_variants(budget.chains_limited());
                let rule_id = result.detector().id();
                let correlation = !projection.supporting.is_empty();
                let mut tags = vec!["process_chain".to_owned(), result.category().to_owned()];
                if correlation {
                    tags.push("correlation".to_owned());
                }
                if projection.process.source_process_inferred {
                    tags.push("inferred_parent".to_owned());
                }
                if !correlation && !projection.process.secondary_rule_ids.is_empty() {
                    tags.push("deduplicated".to_owned());
                }
                tags.extend(result.tags().iter().cloned());
                let score = u64::from(result.risk_points().unwrap_or(0));
                if score == 0 && !correlation {
                    tags.push("informational".to_owned());
                }
                tags.sort();
                tags.dedup();
                let mut items = if correlation {
                    let ids = projection
                        .supporting
                        .iter()
                        .map(|key| {
                            projected_ids
                                .get(key)
                                .cloned()
                                .ok_or(ProcessingError::Projection)
                        })
                        .collect::<Result<Vec<String>, _>>()?;
                    vec![
                        evidence(
                            "correlation_sequence",
                            &projection.process.secondary_rule_ids.join(" -> "),
                            rule_id,
                            &mut budget,
                        )?,
                        evidence("correlated_event_ids", &ids.join(","), rule_id, &mut budget)?,
                    ]
                } else {
                    vec![evidence(
                        "process_chain",
                        &format!(
                            "{} -> {}",
                            projection.process.source_process_name,
                            projection.process.target_process_name
                        ),
                        rule_id,
                        &mut budget,
                    )?]
                };
                if let Some(repeat_count) = projection.repeat_count {
                    items.push(Evidence {
                        field: "repeat_count".to_owned(),
                        redacted_value: repeat_count.to_string(),
                        hash: None,
                        rule_id: Some(rule_id.to_owned()),
                    });
                }
                for variant in variants {
                    let value =
                        serde_json::to_string(variant).map_err(|_| ProcessingError::Projection)?;
                    items.push(evidence(
                        "process_context_variant",
                        &value,
                        rule_id,
                        &mut budget,
                    )?);
                }
                if omitted_variants > 0 {
                    items.push(evidence_omitted(Some(rule_id.to_owned()), omitted_variants));
                }
                for step in &projection.supporting_steps {
                    items.push(evidence(
                        "correlation_process_step",
                        step,
                        rule_id,
                        &mut budget,
                    )?);
                }
                // Event3 permits timeline_anchors only on detection events. Process
                // occurrence linkage must use its existing evidence surface instead.
                let occurrence_indexes = projection
                    .occurrences
                    .iter()
                    .map(|(_, index)| index.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                items.push(evidence(
                    "canonical_occurrences",
                    &occurrence_indexes,
                    rule_id,
                    &mut budget,
                )?);
                for id in result.observation_ids() {
                    items.push(evidence(
                        "canonical_observation_id",
                        id,
                        rule_id,
                        &mut budget,
                    )?);
                }
                let risk_contributions = if score == 0 {
                    Vec::new()
                } else {
                    vec![
                        RiskContribution::new(
                            rule_id,
                            RiskContributionType::DeterministicRule,
                            score,
                            super::tokenization::sanitized(
                                budget.tokenized,
                                &projection.reason,
                                &mut |text| {
                                    telltale_schema::event::PrivacySanitizer::try_sanitize(
                                        telltale_schema::event::SanitizationContext::Evidence,
                                        text,
                                        &mut |bytes| budget.charge(bytes),
                                    )
                                },
                            )?,
                        )
                        .map_err(|_| ProcessingError::Projection)?,
                    ]
                };
                let mut process = projection.process.clone();
                if correlation {
                    process.dedup_key = result
                        .dedupe_key()
                        .ok_or(ProcessingError::Projection)?
                        .to_owned();
                }
                let event = process_chain_event(ProcessChainEventInput {
                    risk_thresholds: context.risk_thresholds,
                    client: evaluation.client,
                    agent: agent.clone(),
                    model: model.clone(),
                    provider: provider.clone(),
                    session_id: session_id.to_owned(),
                    source_path_hash: context.source_path_hash.to_owned(),
                    tool_name: projection.tool_name.clone(),
                    rule_ids: if correlation {
                        vec![rule_id.to_owned()]
                    } else {
                        std::iter::once(rule_id.to_owned())
                            .chain(process.secondary_rule_ids.iter().cloned())
                            .collect()
                    },
                    categories: vec![result.category().to_owned()],
                    detection_classes: vec![projection.detection_class.clone()],
                    signal_types: vec![projection.signal_type.clone()],
                    analytic_intents: vec![projection.analytic_intent.clone()],
                    tags,
                    evidence: items,
                    risk_contributions,
                    event_time: projection.event_time.clone(),
                    confidence: result
                        .confidence()
                        .ok_or(ProcessingError::Projection)?
                        .as_str()
                        .to_owned(),
                    detection_reason: projection.reason.clone(),
                    mitre_attack_techniques: result
                        .techniques()
                        .iter()
                        .map(|t| t.strip_prefix("attack:").unwrap_or(t).to_owned())
                        .collect(),
                    risk_entity_type: "session".to_owned(),
                    risk_entity_value: Some(session_id.to_owned()),
                    process,
                })
                .map_err(|_| ProcessingError::Projection)?;
                let observation_ids = result.observation_ids();
                let mut seen = BTreeSet::new();
                for id in observation_ids {
                    if !seen.insert(id) {
                        continue;
                    }
                    occurrences.push(ProjectedOccurrence {
                        observation_id: id.clone(),
                        finding_index: events.len(),
                        session_id: event.session_id.clone(),
                        timeline_index: proven_occurrence_index(&projection.occurrences, id),
                        occurred_at: if observation_ids.len() == 1 {
                            projection.event_time.clone()
                        } else {
                            None
                        },
                        rule_ids: event.rule_ids.clone(),
                        categories: event.categories.clone(),
                        evidence_fields: Vec::new(),
                    });
                }
                projected_ids.insert(key, event.event_id.clone());
                let finding = result
                    .finding()
                    .map_err(|_| ProcessingError::Projection)?
                    .ok_or(ProcessingError::Projection)?;
                process_events
                    .entry(finding.finding_id().to_owned())
                    .or_default()
                    .push(events.len());
                events.push(event);
            }
        }
        for occurrence in &mut session_occurrences {
            occurrence.finding_index = events.len();
        }
        occurrences.extend(session_occurrences);
        let rule_event = ordinary_detection.as_ref().map(|_| events.len());
        let rule_event_ids = session
            .rules
            .effective_rule_ids()
            .iter()
            .map(|id| terminal_identifier("rule", id))
            .collect::<BTreeSet<_>>();
        events.extend(ordinary_detection);
        for action in &session.action_findings {
            let index = if action.detector_kind() == "process_chain" {
                match action.canonical_findings() {
                    [finding] => process_events
                        .get(finding.finding_id())
                        .and_then(|indexes| match indexes.as_slice() {
                            [index] => Some(*index),
                            _ => None,
                        }),
                    _ => None,
                }
            } else {
                // The action view can match where session selectors do not (it
                // also reads command text as URL text), so the session detection
                // is this action's event only when it carries every action rule.
                rule_event.filter(|_| {
                    action
                        .rule_ids()
                        .iter()
                        .all(|id| rule_event_ids.contains(id))
                })
            };
            action_findings.push(action.clone().with_session_event_index(index));
        }
    }
    occurrences.sort_by(|a, b| {
        a.finding_index
            .cmp(&b.finding_index)
            .then_with(|| a.timeline_index.is_none().cmp(&b.timeline_index.is_none()))
            .then_with(|| a.timeline_index.cmp(&b.timeline_index))
            .then_with(|| a.observation_id.cmp(&b.observation_id))
    });
    // Constructor success alone does not establish terminal exportability.
    for event in &events {
        let bytes = serde_json::to_vec(event).map_err(|_| ProcessingError::Projection)?;
        telltale_schema::event::Event3Record::from_json(&bytes)
            .map_err(|_| ProcessingError::Projection)?;
    }
    Ok(ProjectedSource {
        events,
        occurrences,
        action_findings,
        completion: if omissions.process_events > 0 {
            EvaluationCompletion::VisibilityLimited
        } else {
            evaluation.completion()
        },
        omissions,
        detection_matches,
    })
}

/// Whether an event that was added to is still one a consumer reads.
#[doc(hidden)]
pub fn is_exportable(event: &Event) -> bool {
    serde_json::to_vec(event).is_ok_and(|bytes| {
        bytes.len() <= telltale_schema::event::EVENT3_MAX_INPUT_BYTES
            && telltale_schema::event::Event3Record::from_json(&bytes).is_ok()
    })
}

/// What a session's rule detection is built from.
struct SharedFields<'a> {
    evaluation: &'a CanonicalSourceEvaluation,
    context: &'a Event3CompatibilityContext<'a>,
    session: &'a CanonicalSessionEvaluation,
    session_id: &'a str,
    metadata: Option<&'a Event3SessionMetadata<'a>>,
}

/// The evidence of `session` at `level`, or all it holds.
fn evidence_at(
    session: &RuleV1SessionEvaluation,
    level: Option<Level>,
) -> impl Iterator<Item = &RuleV1MatchEvidence> {
    session
        .detectors()
        .iter()
        .flat_map(move |rule| {
            rule.evidence()
                .iter()
                .filter(move |item| level.is_none_or(|level| rule.group().keeps(level, item.place)))
        })
        .chain(
            level
                .into_iter()
                .flat_map(|level| session.run_steps(Some(level))),
        )
}

/// The session's rule detection event with its occurrences. Without a `level`
/// it holds every match's anchor and the evidence that fits; with one, the
/// anchors and evidence of the matches kept at that level, or at the highest
/// lower one that fits the event.
fn rule_detection(
    shared: &SharedFields<'_>,
    level: Option<Level>,
    budget: &mut super::session::RetentionBudget,
) -> Result<(Event, Vec<ProjectedOccurrence>), ProcessingError> {
    let rules = &shared.session.rules;
    let metadata = rules.compatibility_metadata();
    let mut tags = metadata.tags().to_vec();
    if rules
        .effective_rule_ids()
        .iter()
        .any(|id| id.starts_with("chain."))
    {
        tags.push("chain".to_owned());
    }
    tags.sort();
    tags.dedup();
    let mut event = detection_event(DetectionEventInput {
        risk_thresholds: shared.context.risk_thresholds,
        client: shared.evaluation.client,
        agent: shared.metadata.and_then(|m| m.agent).map(str::to_owned),
        model: shared.metadata.and_then(|m| m.model).map(str::to_owned),
        provider: shared.metadata.and_then(|m| m.provider).map(str::to_owned),
        session_id: shared.session_id.to_owned(),
        source_path_hash: shared.context.source_path_hash.to_owned(),
        tool_name: shared.session.tool_name.clone(),
        rule_ids: rules.effective_rule_ids().to_vec(),
        categories: metadata.categories().to_vec(),
        detection_classes: metadata.detection_classes().to_vec(),
        signal_types: metadata.signal_types().to_vec(),
        analytic_intents: metadata.analytic_intents().to_vec(),
        atlas_tags: metadata.atlas_tags().to_vec(),
        tags,
        evidence: Vec::new(),
        risk_contributions: rules.compatibility_contributions().to_vec(),
        event_time: shared.session.event_time.clone(),
    })
    .map_err(|_| ProcessingError::Projection)?;
    let Some(mut level) = level else {
        let shown = evidence_at(rules, None).collect::<Vec<_>>();
        event.evidence = evidence_items(&shown, budget)?;
        let occurrences = add_anchors(&mut event, rules, &shown)?;
        let places = shown.iter().map(|item| item.occurrence).collect::<Vec<_>>();
        let kept = fit_detection_evidence(&mut event, &places, budget)?;
        withhold(&mut event, kept.into_iter().map(|index| shown[index]));
        return Ok((event, occurrences));
    };
    let limit = telltale_schema::event::EVENT3_MAX_INPUT_BYTES;
    let mut room = limit;
    loop {
        level = event_level(&event, rules, level, room, budget)?;
        let shown = evidence_at(rules, Some(level)).collect::<Vec<_>>();
        let mut limited = event.clone();
        limited.evidence = evidence_items(&shown, budget)?;
        for rule in rules.detectors() {
            let shown = rule
                .evidence()
                .iter()
                .filter(|item| rule.group().keeps(level, item.place))
                .count();
            let omitted = rule.omitted_evidence() + rule.evidence().len() - shown;
            if omitted > 0 {
                limited.evidence.push(evidence_omitted(
                    Some(rule.detector_id().to_owned()),
                    omitted * 2,
                ));
            }
        }
        let occurrences = add_anchors(&mut limited, rules, &shown)?;
        let bytes = json_len(&limited)?;
        budget.charge(bytes)?;
        if bytes <= limit {
            withhold(&mut limited, shown.into_iter());
            return Ok((limited, occurrences));
        }
        // The estimate was short by the identifiers an event rewrites. Every
        // attempt shows less than the one before.
        room = room.saturating_sub(bytes - limit);
        level = level.below().ok_or(ProcessingError::Projection)?;
    }
}

/// The highest level up to `top` whose anchors and evidence fit `room` bytes
/// beside `event`, with an omission marker for every rule.
fn event_level(
    event: &Event,
    rules: &RuleV1SessionEvaluation,
    top: Level,
    room: usize,
    budget: &mut super::session::RetentionBudget,
) -> Result<Level, ProcessingError> {
    let metadata = rules.compatibility_metadata();
    let mut fixed = json_len(event)?;
    let anchor_bytes = json_len(&TimelineAnchor {
        entry_index: usize::MAX,
        rule_ids: rules.triggered_modifier_ids().to_vec(),
        categories: metadata.categories().to_vec(),
        evidence_fields: Vec::new(),
    })? + 1;
    // (level, occurrence, bytes) of each item, in occurrence order.
    let mut items = Vec::new();
    for rule in rules.detectors() {
        if rule.group().matches > 0 {
            let marker = evidence_omitted(Some(rule.detector_id().to_owned()), usize::MAX);
            fixed += item_len(&marker)?;
        }
        for item in rule.evidence() {
            let id = evidence_id_bytes(&item.observation_id, rule.detector_id())?;
            // Its names in the anchor, quoted and separated.
            let names = rule.detector_id().len() + item.evidence.field.len() + 6;
            items.push((
                rule.group().level_of(item.place),
                item.occurrence,
                item_len(&item.evidence)? + id + names,
            ));
        }
    }
    budget.charge(items.iter().map(|(_, _, bytes)| bytes).sum())?;
    items.sort_unstable_by_key(|(_, occurrence, _)| *occurrence);
    Ok(retention::highest(top, |level| {
        let mut bytes = fixed;
        let mut last = None;
        for (_, occurrence, item) in items.iter().filter(|(at, _, _)| *at <= level) {
            if last.replace(occurrence) != Some(occurrence) {
                bytes += anchor_bytes;
            }
            bytes += item;
        }
        bytes <= room
    }))
}

/// The bytes of an observation ID's evidence item, whose hash has one length.
fn evidence_id_bytes(id: &str, rule_id: &str) -> Result<usize, ProcessingError> {
    item_len(&Evidence {
        field: OBSERVATION_ID_FIELD.to_owned(),
        redacted_value: id.to_owned(),
        hash: Some(evidence_hash("")),
        rule_id: Some(rule_id.to_owned()),
    })
}

const OBSERVATION_ID_FIELD: &str = "canonical_observation_id";
/// What the shell rule matches of every command, whatever it runs.
const TOOL_KIND_FIELD: &str = "tool_kind";

/// Each match's evidence followed by its observation.
fn evidence_items(
    shown: &[&RuleV1MatchEvidence],
    budget: &mut super::session::RetentionBudget,
) -> Result<Vec<Evidence>, ProcessingError> {
    let mut items = Vec::with_capacity(shown.len() * 2);
    for projection in shown {
        budget.charge(projection.evidence.redacted_value.len())?;
        items.push(projection.evidence.clone());
        items.push(evidence(
            OBSERVATION_ID_FIELD,
            &projection.observation_id,
            projection.evidence.rule_id.as_deref().unwrap_or_default(),
            budget,
        )?);
    }
    Ok(items)
}

/// Puts a marker over the evidence of an event that it may not show. `shown` are the
/// matches of [`evidence_items`] that it has, which come first. This is after what fits was
/// decided, and makes the event shorter.
fn withhold<'a>(event: &mut Event, shown: impl Iterator<Item = &'a RuleV1MatchEvidence>) {
    for (item, shown) in event.evidence.iter_mut().step_by(2).zip(shown) {
        if shown.is_withheld {
            item.redacted_value = telltale_schema::event::WITHHELD.to_owned();
            // Anyone can compute a plain digest, so none is given of it.
            item.hash = None;
        }
    }
}

/// How many matches an event shows evidence of.
fn shown_matches(event: &Event, rules: &RuleV1SessionEvaluation) -> usize {
    // Shown beside the matches counted.
    let steps = rules
        .run_steps(None)
        .map(|step| {
            (
                step.evidence.rule_id.clone(),
                evidence_hash(&step.observation_id),
            )
        })
        .collect::<BTreeSet<_>>();
    event
        .evidence
        .iter()
        .filter(|item| item.field == OBSERVATION_ID_FIELD)
        .filter(|item| {
            let hash = item.hash.clone().unwrap_or_default();
            steps.is_empty() || !steps.contains(&(item.rule_id.clone(), hash))
        })
        .map(|item| (&item.rule_id, &item.hash))
        .collect::<BTreeSet<_>>()
        .len()
}

/// A match with its rule, or a link.
type ShownId<'a> = (Option<&'a str>, [u8; 16]);

/// What an event shows of the matches and links behind it, in session order, a
/// match with its rule, and whether that is all of them. It shows a match with all
/// of its evidence, and a link with a match of each step. A later record of a call
/// that repeats what a rule matched in its request adds nothing. A match of the shell rule
/// counts when it shows a text that no other match shows: of most commands it only
/// says that a shell ran.
fn shown_ids<'a>(event: &Event, rules: &'a RuleV1SessionEvaluation) -> (Vec<ShownId<'a>>, bool) {
    // How many of a match's items the event has, by its rule and observation.
    let mut items = BTreeMap::<_, usize>::new();
    for item in &event.evidence {
        if item.field == OBSERVATION_ID_FIELD {
            *items.entry((&item.rule_id, item.hash.clone())).or_default() += 1;
        }
    }
    // The fields of each match that the event shows whole.
    let mut fields = BTreeMap::<_, Vec<&str>>::new();
    let evidence = rules.detectors().iter().flat_map(|rule| rule.evidence());
    for item in evidence.chain(rules.run_steps(None)) {
        let found = (
            item.occurrence,
            &item.evidence.rule_id,
            &item.observation_id,
        );
        fields.entry(found).or_default().push(&item.evidence.field);
    }
    fields.retain(|(_, rule, id), fields| {
        items.get(&(*rule, Some(evidence_hash(id)))) == Some(&fields.len())
    });
    // The rules that show a text of each observation.
    let mut texts = BTreeMap::<_, BTreeSet<_>>::new();
    for ((at, rule, _), fields) in &fields {
        for field in fields.iter().filter(|field| **field != TOOL_KIND_FIELD) {
            texts.entry((*at, *field)).or_default().insert(*rule);
        }
    }
    let says = |at: usize, rule: &Option<String>, fields: &[&str]| {
        rule.as_deref() != Some(SHELL_RULE)
            || fields.iter().any(|field| {
                let by = texts.get(&(at, *field));
                by.is_some_and(|rules| rules.len() == 1)
            })
    };
    let places = fields
        .iter()
        .filter(|((at, rule, _), fields)| says(*at, rule, fields))
        .map(|((at, rule, _), _)| (*at, rule.as_deref()))
        .collect::<BTreeSet<_>>();
    let steps = places.iter().map(|(at, _)| *at).collect::<BTreeSet<_>>();
    let links = rules.link_ids();
    let omits = |item: &Evidence| item.field == EVIDENCE_OMITTED_FIELD;
    let mut all = links.all && !event.evidence.iter().any(omits);
    let mut shown = Vec::new();
    for rule in rules.detectors() {
        let ids = rule.match_ids();
        let counts = rule.detector_id() != SHELL_RULE;
        all &= !counts || ids.len() == rule.group().matches;
        for id in ids {
            let of = Some(rule.detector_id());
            if places.contains(&(id.occurrence, of)) {
                all &= id.hash.is_some();
                // Its request stands for it, if the event shows that too.
                if id.request.is_some_and(|at| places.contains(&(at, of))) {
                    continue;
                }
                shown.extend(id.hash.map(|hash| (id.occurrence, hash, of)));
            } else {
                all &= !counts;
            }
        }
    }
    for (link, hash) in &links.links {
        if link.iter().all(|step| steps.contains(step)) {
            shown.extend(link.last().map(|step| (*step, *hash, None)));
        } else {
            all = false;
        }
    }
    shown.sort_unstable();
    let shown = shown.into_iter().map(|(_, hash, rule)| (rule, hash));
    (shown.collect(), all)
}

/// Adds one anchor per shown observation and returns its occurrences.
fn add_anchors(
    event: &mut Event,
    rules: &RuleV1SessionEvaluation,
    shown: &[&RuleV1MatchEvidence],
) -> Result<Vec<ProjectedOccurrence>, ProcessingError> {
    let categories = rules.compatibility_metadata().categories();
    let mut anchors = BTreeMap::new();
    for projection in shown {
        let (anchor, retained) = anchors.entry(projection.occurrence).or_insert_with(|| {
            (
                TimelineAnchor {
                    entry_index: projection.occurrence,
                    rule_ids: Vec::new(),
                    categories: categories.to_vec(),
                    evidence_fields: Vec::new(),
                },
                projection,
            )
        });
        if retained.observation_id != projection.observation_id
            || retained.occurred_at != projection.occurred_at
        {
            return Err(ProcessingError::Projection);
        }
        if let Some(rule_id) = &projection.evidence.rule_id {
            anchor.rule_ids.push(rule_id.clone());
        }
        anchor
            .evidence_fields
            .push(projection.evidence.field.clone());
    }
    let mut occurrences = Vec::with_capacity(anchors.len());
    for (mut anchor, retained) in anchors.into_values() {
        anchor
            .rule_ids
            .extend(rules.triggered_modifier_ids().iter().cloned());
        anchor.rule_ids.sort();
        anchor.rule_ids.dedup();
        anchor.evidence_fields.sort();
        anchor.evidence_fields.dedup();
        occurrences.push(ProjectedOccurrence {
            observation_id: retained.observation_id.clone(),
            finding_index: 0,
            session_id: event.session_id.clone(),
            timeline_index: Some(anchor.entry_index),
            occurred_at: retained.occurred_at.clone(),
            rule_ids: anchor.rule_ids.clone(),
            categories: anchor.categories.clone(),
            evidence_fields: anchor.evidence_fields.clone(),
        });
        event.timeline_anchors.push(anchor);
    }
    event.timeline_anchors =
        canonicalize_timeline_anchors(std::mem::take(&mut event.timeline_anchors));
    Ok(occurrences)
}

fn json_len(value: &impl serde::Serialize) -> Result<usize, ProcessingError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|_| ProcessingError::Projection)
}

/// An evidence item's serialized bytes in an event, plus its separator.
fn item_len(item: &Evidence) -> Result<usize, ProcessingError> {
    telltale_schema::event::emitted_evidence_bytes(item)
        .map(|bytes| bytes + 1)
        .ok_or(ProcessingError::Projection)
}

fn evidence_omitted(rule_id: Option<String>, count: usize) -> Evidence {
    Evidence {
        field: EVIDENCE_OMITTED_FIELD.to_owned(),
        redacted_value: count.to_string(),
        hash: None,
        rule_id,
    }
}

/// Fits a session detection event within `EVENT3_MAX_INPUT_BYTES`. An event
/// that fits is not touched. Otherwise every timeline anchor stays, the
/// evidence of the earliest occurrences that fits stays in its original order,
/// and each rule that lost evidence gains one `evidence_omitted` item with the
/// omitted item count. Rules, scores and anchors are unchanged. An event whose
/// evidence-free form does not fit fails projection as before.
/// `occurrences` holds each retained match's occurrence, in evidence order;
/// each match carries two evidence items. Gives the indexes of the matches that stay.
pub(crate) fn fit_detection_evidence(
    event: &mut Event,
    occurrences: &[usize],
    budget: &mut super::session::RetentionBudget,
) -> Result<BTreeSet<usize>, ProcessingError> {
    let limit = telltale_schema::event::EVENT3_MAX_INPUT_BYTES;
    let total = json_len(&*event)?;
    if total <= limit {
        return Ok((0..occurrences.len()).collect());
    }
    budget.charge(total)?;
    if event.evidence.len() != occurrences.len() * 2 {
        return Err(ProcessingError::Projection);
    }
    let evidence = std::mem::take(&mut event.evidence);
    let base = json_len(&*event)?;
    // Each item costs its emitted encoding and a separator; the last has none.
    let pair_bytes = evidence
        .chunks(2)
        .map(|pair| Ok(item_len(&pair[0])? + item_len(&pair[1])?))
        .collect::<Result<Vec<_>, ProcessingError>>()?;
    budget.charge(base.saturating_add(pair_bytes.iter().sum()))?;
    let mut order = (0..occurrences.len()).collect::<Vec<_>>();
    order.sort_by_key(|&index| (occurrences[index], index));
    let mut kept = order.len();
    let mut item_bytes = pair_bytes.iter().sum::<usize>();
    let mut omitted = BTreeMap::<Option<String>, usize>::new();
    while base + item_bytes.saturating_sub(1) > limit {
        kept = kept.checked_sub(1).ok_or(ProcessingError::Projection)?;
        let index = order[kept];
        item_bytes -= pair_bytes[index];
        for item in &evidence[index * 2..index * 2 + 2] {
            let count = omitted.entry(item.rule_id.clone()).or_default();
            if *count > 0 {
                item_bytes -= item_len(&evidence_omitted(item.rule_id.clone(), *count))?;
            }
            *count += 1;
            item_bytes += item_len(&evidence_omitted(item.rule_id.clone(), *count))?;
        }
    }
    let keep = order[..kept].iter().copied().collect::<BTreeSet<_>>();
    event.evidence = evidence
        .chunks(2)
        .enumerate()
        .filter(|(index, _)| keep.contains(index))
        .flat_map(|(_, pair)| pair.iter().cloned())
        .chain(
            omitted
                .into_iter()
                .map(|(rule_id, count)| evidence_omitted(rule_id, count)),
        )
        .collect();
    if json_len(&*event)? > limit {
        return Err(ProcessingError::Projection);
    }
    Ok(keep)
}

pub(super) fn correlation_key(id: &CorrelationId) -> (u8, &str) {
    let origin = match id.origin() {
        CorrelationOrigin::SourceReported => 0,
        CorrelationOrigin::TelltaleOriginated => 1,
    };
    (origin, id.value())
}

fn proven_occurrence_index(associations: &[(String, usize)], id: &str) -> Option<usize> {
    let mut indexes = associations
        .iter()
        .filter(|(retained_id, _)| retained_id == id)
        .map(|(_, index)| *index);
    let index = indexes.next()?;
    indexes.all(|other| other == index).then_some(index)
}

/// Charge objects/vectors and every retained text item before copying any of
/// the anchor or occurrence material. Uses the same source-wide hard limits.
fn charge_projection_values<'a>(
    budget: &mut super::session::RetentionBudget,
    mut items: usize,
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), ProcessingError> {
    let mut bytes = 0usize;
    for value in values {
        super::session::RetentionBudget::validate_text(value)?;
        items = items.checked_add(1).ok_or(ProcessingError::Bounds)?;
        bytes = bytes
            .checked_add(value.len())
            .ok_or(ProcessingError::Bounds)?;
    }
    budget.consume(items, bytes)
}

fn validate_projection_budget(
    evaluation: &CanonicalSourceEvaluation,
    context: &Event3CompatibilityContext<'_>,
    metadata_index: &BTreeMap<(u8, String), &Event3SessionMetadata<'_>>,
    [level, chains]: [Option<Level>; 2],
    budget: &mut super::session::RetentionBudget,
) -> Result<(), ProcessingError> {
    for session in &evaluation.sessions {
        // Constructors retain source IDs; terminal serialization can expand
        // them. Reserve the larger representation without weakening retention
        // accounting for long source IDs that serialize to a shorter hash.
        let source_session_id = session.session_id.as_ref().map(|id| id.value());
        let terminal_session_id =
            source_session_id.map(telltale_schema::event::terminal_session_id);
        let retained_session_id = source_session_id.map(|source| {
            terminal_session_id
                .as_deref()
                .filter(|terminal| terminal.len() > source.len())
                .unwrap_or(source)
        });
        let metadata = session.session_id.as_ref().and_then(|id| {
            metadata_index
                .get(&(correlation_key(id).0, id.value().to_owned()))
                .copied()
        });
        let shared = std::iter::once(context.source_path_hash)
            .chain(retained_session_id)
            .chain(session.event_time.as_deref())
            .chain(session.tool_name.as_deref())
            .chain(metadata.and_then(|value| value.agent))
            .chain(metadata.and_then(|value| value.model))
            .chain(metadata.and_then(|value| value.provider));
        let shared_bytes = projection_text_bytes(shared)?;
        if !session.rules.effective_rule_ids().is_empty() {
            let projection_count = evidence_at(&session.rules, level).count();
            let mut bytes = shared_bytes;
            bytes = add_projection_strings(bytes, session.rules.effective_rule_ids())?;
            let metadata = session.rules.compatibility_metadata();
            for values in [
                metadata.categories(),
                metadata.detection_classes(),
                metadata.signal_types(),
                metadata.analytic_intents(),
                metadata.atlas_tags(),
                metadata.tags(),
            ] {
                bytes = add_projection_strings(bytes, values)?;
            }
            for contribution in session.rules.compatibility_contributions() {
                bytes = bytes
                    .checked_add(projection_text_bytes([
                        contribution.id(),
                        contribution.rationale(),
                    ])?)
                    .ok_or(ProcessingError::Bounds)?;
            }
            for projection in evidence_at(&session.rules, level) {
                bytes = bytes
                    .checked_add(projection_text_bytes([
                        projection.observation_id.as_str(),
                        projection.evidence.field.as_str(),
                        projection.evidence.redacted_value.as_str(),
                        projection.evidence.hash.as_deref().unwrap_or_default(),
                        projection.evidence.rule_id.as_deref().unwrap_or_default(),
                    ])?)
                    .ok_or(ProcessingError::Bounds)?;
            }
            budget.consume(
                projection_count
                    .checked_mul(2)
                    .and_then(|count| count.checked_add(1))
                    .ok_or(ProcessingError::Bounds)?,
                bytes,
            )?;
            let mut anchors = BTreeMap::new();
            for projection in evidence_at(&session.rules, level) {
                anchors
                    .entry(projection.occurrence)
                    .or_insert_with(Vec::new)
                    .push(projection);
            }
            for projections in anchors.into_values() {
                let retained = projections[0];
                let rules = projections
                    .iter()
                    .filter_map(|projection| projection.evidence.rule_id.as_deref())
                    .chain(
                        session
                            .rules
                            .triggered_modifier_ids()
                            .iter()
                            .map(String::as_str),
                    )
                    .collect::<BTreeSet<_>>();
                let fields = projections
                    .iter()
                    .map(|projection| projection.evidence.field.as_str())
                    .collect::<BTreeSet<_>>();
                let anchor_values = || {
                    rules
                        .iter()
                        .copied()
                        .chain(metadata.categories().iter().map(String::as_str))
                        .chain(fields.iter().copied())
                };
                // Temporary anchor vectors retain duplicates until canonicalized.
                charge_projection_values(
                    budget,
                    4,
                    projections
                        .iter()
                        .filter_map(|projection| projection.evidence.rule_id.as_deref())
                        .chain(
                            projections
                                .iter()
                                .map(|projection| projection.evidence.field.as_str()),
                        )
                        .chain(
                            session
                                .rules
                                .triggered_modifier_ids()
                                .iter()
                                .map(String::as_str),
                        )
                        .chain(metadata.categories().iter().map(String::as_str)),
                )?;
                charge_projection_values(
                    budget,
                    4,
                    std::iter::once(retained.observation_id.as_str())
                        .chain(retained_session_id)
                        .chain(retained.occurred_at.as_deref())
                        .chain(anchor_values()),
                )?;
            }
        }
        let Some(processes) = &session.processes else {
            continue;
        };
        budget.whole(|budget| {
            for (result, projection) in processes.projections(chains) {
                let projection = projection.ok_or(ProcessingError::Projection)?;
                let (variants, omitted_variants) =
                    projection.shown_variants(budget.chains_limited());
                let mut bytes = shared_bytes
                    .checked_add(
                        process_context_bytes(&projection.process)
                            .map_err(|_| ProcessingError::Bounds)?,
                    )
                    .ok_or(ProcessingError::Bounds)?;
                bytes = bytes
                    .checked_add(projection_text_bytes([
                        result.detector().id(),
                        result.category(),
                        projection.detection_class.as_str(),
                        projection.signal_type.as_str(),
                        projection.analytic_intent.as_str(),
                        projection.reason.as_str(),
                    ])?)
                    .ok_or(ProcessingError::Bounds)?;
                for variant in variants {
                    bytes = bytes
                        .checked_add(
                            process_context_bytes(variant).map_err(|_| ProcessingError::Bounds)?,
                        )
                        .ok_or(ProcessingError::Bounds)?;
                }
                bytes = add_projection_strings(bytes, &projection.supporting_steps)?;
                bytes = add_projection_strings(bytes, result.observation_ids())?;
                let base_evidence = if projection.supporting.is_empty() {
                    1
                } else {
                    2
                };
                let item_count = [
                    1usize,
                    base_evidence,
                    usize::from(projection.repeat_count.is_some()),
                    variants.len(),
                    usize::from(omitted_variants > 0),
                    projection.supporting_steps.len(),
                    1,
                    result.observation_ids().len(),
                ]
                .into_iter()
                .try_fold(0usize, |count, next| {
                    count.checked_add(next).ok_or(ProcessingError::Bounds)
                })?;
                budget.consume(item_count, bytes)?;
                let mut seen = BTreeSet::new();
                for id in result
                    .observation_ids()
                    .iter()
                    .filter(|id| seen.insert(*id))
                {
                    let secondary = if projection.supporting.is_empty() {
                        projection.process.secondary_rule_ids.as_slice()
                    } else {
                        &[]
                    };
                    charge_projection_values(
                        budget,
                        4,
                        [
                            id.as_str(),
                            retained_session_id.ok_or(ProcessingError::Projection)?,
                            result.detector().id(),
                            result.category(),
                        ]
                        .into_iter()
                        .chain(
                            (result.observation_ids().len() == 1)
                                .then_some(projection.event_time.as_deref())
                                .flatten(),
                        )
                        .chain(secondary.iter().map(String::as_str)),
                    )?;
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn projection_text_bytes<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Result<usize, ProcessingError> {
    retained_text_bytes(values).map_err(|_| ProcessingError::Bounds)
}

fn add_projection_strings(bytes: usize, values: &[String]) -> Result<usize, ProcessingError> {
    add_text_list_bytes(bytes, values).map_err(|_| ProcessingError::Bounds)
}

#[cfg(test)]
mod tests;
