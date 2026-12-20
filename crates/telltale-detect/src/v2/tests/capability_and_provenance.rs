use super::*;

#[test]
fn tool_stage_is_absent_outside_tool_family() {
    let registry = SelectorRegistry::new();
    let selector = SelectorId::parse("tool.stage").expect("selector");
    let tool_observation = tool("synthetic", "tool-stage");
    let tool_resolution = registry.resolve(selector, &tool_observation).unwrap();
    assert_eq!(tool_resolution.presence(), SelectorPresence::Present);
    assert_eq!(
        tool_resolution.value(),
        Some(&JsonValue::string("requested"))
    );
    assert_eq!(
        tool_resolution
            .metadata()
            .expect("derived stage metadata")
            .provenance(),
        FactProvenance::Derived
    );

    let message_observation = message(MessageRole::User, "synthetic", "message-stage");
    let runtime_observation = body_observation(
        ObservationBody::Runtime(
            RuntimeObservation::new()
                .with_state_marker("observed")
                .expect("runtime state"),
        ),
        ObservationStage::RuntimeObserved,
        "runtime-stage",
        &[("runtime.state_marker", FactProvenance::Reported)],
    );
    for observation in [message_observation, runtime_observation] {
        let resolution = registry.resolve(selector, &observation).unwrap();
        assert_eq!(resolution.presence(), SelectorPresence::Absent);
        assert!(resolution.value().is_none());
    }
}

#[test]
fn capability_preflight_is_explicit_and_result_visibility_is_not_execution_visibility() {
    // ToolCall is supported here and ToolExecution is not. No rule target
    // needs ToolExecution, so a call with no result is a no-match.
    let observation = tool("synthetic command", "cap-supported");
    let (result, signal) = rule_detector(&["message.user_text"], "shell")
        .evaluate_to_signal(&observation)
        .unwrap();
    assert_eq!(result.evaluation_status(), EvaluationStatus::NotApplicable);
    assert!(signal.is_none());

    let result = rule_detector(&["tool.name"], "shell")
        .evaluate(&observation)
        .unwrap();
    assert_eq!(result.evaluation_status(), EvaluationStatus::EvaluatedMatch);

    let result = rule_detector(&["tool.result"], "synthetic")
        .evaluate(&observation)
        .unwrap();
    assert_eq!(
        result.evaluation_status(),
        EvaluationStatus::EvaluatedNoMatch
    );
}

#[test]
fn capability_precedence_is_independent_of_capability_order() {
    use CapabilityAvailability::{Supported, Unknown, Unsupported};
    let detector = rule_detector(&["tool.name", "message.user_text"], "shell");
    for (tool_call, user_context, expected) in [
        (
            Unsupported,
            Unknown,
            NonEvaluationReason::RequiredCapabilityUnsupported,
        ),
        (
            Unknown,
            Unsupported,
            NonEvaluationReason::RequiredCapabilityUnsupported,
        ),
        (
            Supported,
            Unknown,
            NonEvaluationReason::RequiredCapabilityUnknown,
        ),
    ] {
        let observation = observation_with_capability(
            &tool("synthetic", "capability-precedence"),
            CapabilityContext::new()
                .with_override(CapabilityId::ToolCall, tool_call)
                .with_override(CapabilityId::UserContext, user_context),
        );
        let result = detector.evaluate(&observation).unwrap();
        assert_eq!(result.evaluation_status(), EvaluationStatus::NotEvaluated);
        assert_eq!(result.non_evaluation_reason(), Some(expected));
    }
}

#[test]
fn missing_context_is_unknown_and_unsupported_is_not_a_no_match() {
    let observation = tool("synthetic", "missing-context");
    let detector = rule_detector(&["tool.name"], "shell");
    let result = detector
        .evaluate(&observation_without_capability(&observation))
        .unwrap();
    assert_eq!(result.evaluation_status(), EvaluationStatus::NotEvaluated);
    assert_eq!(
        result.non_evaluation_reason(),
        Some(NonEvaluationReason::RequiredCapabilityUnknown)
    );

    let unsupported = observation_with_capability(
        &observation,
        CapabilityContext::new()
            .with_override(CapabilityId::ToolCall, CapabilityAvailability::Unsupported),
    );
    let result = detector.evaluate(&unsupported).unwrap();
    assert_eq!(result.evaluation_status(), EvaluationStatus::NotEvaluated);
    assert_eq!(
        result.non_evaluation_reason(),
        Some(NonEvaluationReason::RequiredCapabilityUnsupported)
    );
}
