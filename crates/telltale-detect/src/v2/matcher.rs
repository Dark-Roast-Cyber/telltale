//! Match states, the pattern size bound and the capability preflight.

use std::collections::BTreeSet;

use telltale_schema::observation::{CapabilityAvailability, CapabilityContext, CapabilityId};

use super::types::NonEvaluationReason;

pub const MAX_PATTERN_BYTES: usize = telltale_rules::MAX_PATTERN_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchState {
    Match,
    NoMatch,
    NotEvaluated(NonEvaluationReason),
}

pub(crate) fn preflight_required_capabilities(
    capabilities: &BTreeSet<CapabilityId>,
    context: Option<&CapabilityContext>,
) -> Option<NonEvaluationReason> {
    let mut availability = Vec::new();
    for capability in capabilities {
        let status = context
            .map(|context| context.resolve(*capability))
            .unwrap_or(CapabilityAvailability::Unknown);
        availability.push(status);
    }
    if availability.contains(&CapabilityAvailability::Unsupported) {
        Some(NonEvaluationReason::RequiredCapabilityUnsupported)
    } else if availability.contains(&CapabilityAvailability::Unknown) {
        Some(NonEvaluationReason::RequiredCapabilityUnknown)
    } else {
        None
    }
}
