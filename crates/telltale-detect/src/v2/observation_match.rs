//! The only active Detection v2 detector: a bounded observation matcher.

use std::collections::BTreeSet;
use telltale_rules::RuleV1ContentMatcher;

use telltale_schema::observation::{
    CanonicalObservationV2, CapabilityId, ObservationFamily, ObservationStage,
};

use super::matcher::{MatchState, preflight_required_capabilities};
use super::types::{
    DetectionError, DetectorIdentity, DetectorResult, EvaluationStatus, FindingMetadata,
};

pub const MAX_REQUIRED_CAPABILITIES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchSurface {
    Text,
    Structured,
}

impl MatchSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Structured => "structured",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledObservationMatchDetector {
    detector: DetectorIdentity,
    families: Vec<ObservationFamily>,
    stages: Vec<ObservationStage>,
    match_surface: MatchSurface,
    required_capabilities: BTreeSet<CapabilityId>,
    metadata: FindingMetadata,
    content: RuleContent,
}

/// The rule's content matcher, its targets, and the action view's readings it
/// also takes (see `actions::session_reading`).
#[derive(Debug, Clone)]
pub(super) struct RuleContent {
    pub(super) matcher: RuleV1ContentMatcher,
    pub(super) targets: Vec<String>,
    pub(super) reading: super::actions::SessionReading,
}

impl CompiledObservationMatchDetector {
    pub(super) fn new(
        detector: DetectorIdentity,
        mut families: Vec<ObservationFamily>,
        mut stages: Vec<ObservationStage>,
        required_capabilities: BTreeSet<CapabilityId>,
        metadata: FindingMetadata,
        content: RuleContent,
    ) -> Result<Self, DetectionError> {
        if detector.kind() != super::types::DetectorKind::ObservationMatch {
            return Err(DetectionError::UnsupportedDetectorKind);
        }
        if families.is_empty()
            || families.len() > 12
            || stages.is_empty()
            || stages.len() > 16
            || required_capabilities.len() > MAX_REQUIRED_CAPABILITIES
        {
            return Err(DetectionError::InvalidBounds);
        }
        families.sort_by_key(|family| family.as_str());
        families.dedup();
        stages.sort_by_key(|stage| stage.as_str());
        stages.dedup();
        if stages
            .iter()
            .any(|stage| !family_compatible_with_any(*stage, &families))
        {
            return Err(DetectionError::InvalidMetadata);
        }
        Ok(Self {
            detector,
            families,
            stages,
            match_surface: MatchSurface::Text,
            required_capabilities,
            metadata,
            content,
        })
    }

    pub fn detector(&self) -> &DetectorIdentity {
        &self.detector
    }
    pub fn families(&self) -> &[ObservationFamily] {
        &self.families
    }
    pub fn stages(&self) -> &[ObservationStage] {
        &self.stages
    }
    pub fn match_surface(&self) -> MatchSurface {
        self.match_surface
    }
    pub fn required_capabilities(&self) -> impl Iterator<Item = CapabilityId> + '_ {
        self.required_capabilities.iter().copied()
    }

    pub fn evaluate(&self, observation: &CanonicalObservationV2) -> DetectorResult {
        self.try_evaluate(observation, &mut super::session::RetentionBudget::new())
            .unwrap_or_else(|_| {
                DetectorResult::detector_error(
                    self.detector.clone(),
                    self.metadata.clone(),
                    super::Diagnostic::new(
                        super::DiagnosticKind::RuntimeDetectorError,
                        "evaluation_byte_budget",
                    )
                    .expect("closed diagnostic"),
                )
                .expect("validated detector metadata")
            })
    }

    pub(crate) fn try_evaluate(
        &self,
        observation: &CanonicalObservationV2,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<DetectorResult, super::session::ProcessingError> {
        self.try_evaluate_with(observation, budget, None, false)
    }

    /// [`Self::try_evaluate`] with `matcher` in place of the rule's own (a
    /// typed matcher over tokenized text), and with a message whose content
    /// was withheld read as not visible.
    pub(crate) fn try_evaluate_with(
        &self,
        observation: &CanonicalObservationV2,
        budget: &mut super::session::RetentionBudget,
        matcher: Option<&telltale_rules::RuleV1ContentMatcher>,
        message_withheld: bool,
    ) -> Result<DetectorResult, super::session::ProcessingError> {
        budget.charge(1)?;
        budget.charge(
            self.metadata
                .clone_bytes()
                .saturating_add(self.detector.id().len()),
        )?;
        budget.charge(
            observation
                .observation_id()
                .len()
                .saturating_add(observation.session_id().map_or(0, |id| id.value().len())),
        )?;
        let capability_context = observation.capability_context().cloned();
        let metadata = self.metadata.clone();
        if !self.families.contains(&observation.kind())
            || !self.stages.contains(&observation.stage())
        {
            let result = DetectorResult::evaluated(
                self.detector.clone(),
                EvaluationStatus::NotApplicable,
                None,
                None,
                metadata,
                capability_context,
                Vec::new(),
            )
            .expect("validated detector metadata remains valid");
            return Ok(result
                .with_match_surface(self.match_surface.as_str())
                .expect("validated match surface remains valid"));
        }
        if let Some(reason) = preflight_required_capabilities(
            &self.required_capabilities,
            observation.capability_context(),
        ) {
            let result = DetectorResult::evaluated(
                self.detector.clone(),
                EvaluationStatus::NotEvaluated,
                Some(reason),
                None,
                metadata,
                capability_context,
                Vec::new(),
            )
            .expect("validated detector metadata remains valid");
            return Ok(result
                .with_match_surface(self.match_surface.as_str())
                .expect("validated match surface remains valid"));
        }

        let (state, paths) = super::rule_v1::evaluate_content_matcher(
            matcher.unwrap_or(&self.content.matcher),
            &self.content.targets,
            self.content.reading,
            observation,
            budget,
            message_withheld,
        )?;
        let (status, reason, paths) = match &state {
            MatchState::Match => (EvaluationStatus::EvaluatedMatch, None, paths),
            MatchState::NoMatch => (EvaluationStatus::EvaluatedNoMatch, None, Vec::new()),
            MatchState::NotEvaluated(reason) => {
                (EvaluationStatus::NotEvaluated, Some(*reason), Vec::new())
            }
        };
        let result = DetectorResult::evaluated(
            self.detector.clone(),
            status,
            reason,
            Some(observation),
            metadata,
            capability_context,
            paths,
        )
        .expect("validated detector metadata remains valid");
        Ok(result
            .with_match_surface(self.match_surface.as_str())
            .expect("validated match surface remains valid"))
    }

    pub fn evaluate_to_signal(
        &self,
        observation: &CanonicalObservationV2,
    ) -> (DetectorResult, Option<super::types::Signal>) {
        let result = self.evaluate(observation);
        let signal = result.signal().expect("evaluated result identity is valid");
        (result, signal)
    }
}

fn family_compatible_with_any(stage: ObservationStage, families: &[ObservationFamily]) -> bool {
    families.iter().any(|family| match family {
        ObservationFamily::Message => stage == ObservationStage::MessageObserved,
        ObservationFamily::Inference => matches!(
            stage,
            ObservationStage::InferenceRequested
                | ObservationStage::InferenceStarted
                | ObservationStage::InferenceCompleted
                | ObservationStage::InferenceFailed
        ),
        ObservationFamily::Tool => matches!(
            stage,
            ObservationStage::ToolProposed
                | ObservationStage::ToolRequested
                | ObservationStage::ToolExecutionStarted
                | ObservationStage::ToolExecutionCompleted
                | ObservationStage::ToolResultReturned
        ),
        ObservationFamily::ToolDefinition => stage == ObservationStage::DefinitionChanged,
        ObservationFamily::Mcp => stage == ObservationStage::McpInventoryChanged,
        ObservationFamily::Process => stage == ObservationStage::ProcessObserved,
        ObservationFamily::File => stage == ObservationStage::FileObserved,
        ObservationFamily::Network => stage == ObservationStage::NetworkObserved,
        ObservationFamily::Browser => stage == ObservationStage::BrowserObserved,
        ObservationFamily::Runtime => matches!(
            stage,
            ObservationStage::RuntimeObserved | ObservationStage::RuntimeChanged
        ),
        ObservationFamily::Session => matches!(
            stage,
            ObservationStage::SessionOpened
                | ObservationStage::SessionUpdated
                | ObservationStage::SessionClosed
        ),
        ObservationFamily::Other => stage == ObservationStage::OtherObserved,
    })
}
