use telltale_rules::RuleV1CompatibilityMatcher;
use telltale_schema::observation::ObservationId;

use super::*;
use crate::v2::{DetectorResult, Diagnostic, DiagnosticKind, FindingKind, NonEvaluationReason};

fn bundled() -> crate::v2::actions::BundledProfiles {
    let bundled = telltale_rules::load_default_rule_set()
        .unwrap()
        .compatibility_export();
    crate::v2::actions::BundledProfiles::load(&bundled, &mut bundled.regex_cache()).unwrap()
}

fn native() -> crate::v2::actions::NativePredicates {
    crate::v2::actions::NativePredicates::compile(&mut Default::default()).unwrap()
}

fn identity() -> DetectorIdentity {
    DetectorIdentity::new(DetectorKind::ObservationMatch, "synthetic.aggregate").unwrap()
}

fn metadata() -> FindingMetadata {
    FindingMetadata::new(FindingKind::SecurityDetection, "synthetic", Severity::Low).unwrap()
}

fn add_detector_result(aggregate: &mut RuleV1DetectorSessionEvaluation, result: DetectorResult) {
    add_outcome(
        aggregate,
        ObservationOutcome {
            status: result.evaluation_status(),
            reason: result.non_evaluation_reason(),
            paths: result.matched_selector_paths().to_vec(),
            reached_content: true,
        },
    );
}

#[test]
fn detector_session_precedence_retains_counts_and_reasons() {
    let mut aggregate = RuleV1DetectorSessionEvaluation {
        detector_id: "synthetic.aggregate".to_owned(),
        ..RuleV1DetectorSessionEvaluation::default()
    };
    add_detector_result(
        &mut aggregate,
        DetectorResult::new(identity(), EvaluationStatus::NotApplicable, metadata()).unwrap(),
    );
    assert_eq!(aggregate.outcome(), RuleV1DetectorOutcome::NotApplicable);
    add_detector_result(
        &mut aggregate,
        DetectorResult::new(identity(), EvaluationStatus::EvaluatedNoMatch, metadata()).unwrap(),
    );
    assert_eq!(aggregate.outcome(), RuleV1DetectorOutcome::NoMatch);
    for reason in [
        NonEvaluationReason::TypeMismatch,
        NonEvaluationReason::RequiredCapabilityUnknown,
    ] {
        add_detector_result(
            &mut aggregate,
            DetectorResult::not_evaluated(identity(), reason, metadata()).unwrap(),
        );
    }
    assert_eq!(aggregate.outcome(), RuleV1DetectorOutcome::Indeterminate);
    add_detector_result(
        &mut aggregate,
        DetectorResult::detector_error(
            identity(),
            metadata(),
            Diagnostic::new(DiagnosticKind::RuntimeDetectorError, "synthetic_error").unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(aggregate.outcome(), RuleV1DetectorOutcome::Error);
    let observation_id = ObservationId::new(
        "obs:v2:sha256:1111111111111111111111111111111111111111111111111111111111111111",
    )
    .unwrap();
    add_detector_result(
        &mut aggregate,
        DetectorResult::evaluated_match(identity(), &[observation_id], metadata())
            .unwrap()
            .with_matched_selector_paths(vec!["compat.v1.command".to_owned()])
            .unwrap(),
    );

    assert_eq!(aggregate.outcome(), RuleV1DetectorOutcome::Match);
    assert_eq!(aggregate.evaluated_match_count(), 1);
    assert_eq!(aggregate.evaluated_no_match_count(), 1);
    assert_eq!(aggregate.not_evaluated_count(), 2);
    assert_eq!(aggregate.not_applicable_count(), 1);
    assert_eq!(aggregate.detector_error_count(), 1);
    assert_eq!(
        aggregate.non_evaluation_reason_counts(),
        &BTreeMap::from([
            ("required_capability_unknown".to_owned(), 1),
            ("type_mismatch".to_owned(), 1),
        ])
    );
}

/// A rule with one matcher per target, in order. The loader rejects unknown
/// fields and bad patterns, so the compiler's own checks need a built rule.
fn rule(targets: &[&str]) -> RuleV1CompatibilityRule {
    let mut rule = crate::v2::bundled_plan().action_export().rules()[0].clone();
    rule.id = "synthetic.targets".to_owned();
    rule.matchers = targets
        .iter()
        .map(|target| RuleV1CompatibilityMatcher {
            target: (*target).to_owned(),
            regex: "synthetic".to_owned(),
            exclusion_regex: None,
            scope: Default::default(),
        })
        .collect();
    rule
}

#[test]
fn every_rule_target_pins_its_families_stages_and_required_capabilities() {
    /// Families, stages and required capabilities.
    type Expected = [&'static str; 3];
    const MESSAGE: Expected = ["message", "observed", "user_context"];
    const TOOL: Expected = [
        "tool",
        "execution_completed execution_started proposed requested result_returned",
        "tool_call",
    ];
    const BOTH: Expected = [
        "message tool",
        "execution_completed execution_started observed proposed requested result_returned",
        "tool_call user_context",
    ];
    let cases: [(&[&str], Expected); 13] = [
        (&["arguments"], TOOL),
        (&["assistant_context"], MESSAGE),
        (&["command"], TOOL),
        (&["file_path"], TOOL),
        (&["tool_kind"], TOOL),
        (&["tool_name"], TOOL),
        (&["tool_result"], TOOL),
        (&["url"], TOOL),
        (&["user_context"], MESSAGE),
        (&["written_path"], TOOL),
        (&["assistant_context", "user_context"], MESSAGE),
        (&["command", "user_context", "command"], BOTH),
        (&["user_context", "command"], BOTH),
    ];
    assert!(
        telltale_rules::SUPPORTED_RULE_TARGETS
            .iter()
            .all(|target| cases.iter().any(|(targets, _)| *targets == [*target]))
    );
    for (targets, expected) in cases {
        let detector = compile_rule(
            &rule(targets),
            &bundled(),
            &native(),
            &mut Default::default(),
        )
        .unwrap();
        let families = detector.families().iter().map(|value| value.as_str());
        let stages = detector.stages().iter().map(|value| value.as_str());
        let capabilities = detector.required_capabilities().map(|value| value.as_str());
        assert_eq!(
            [
                families.collect::<Vec<_>>().join(" "),
                stages.collect::<Vec<_>>().join(" "),
                capabilities.collect::<Vec<_>>().join(" "),
            ],
            expected,
            "{targets:?}"
        );
    }
}

/// Hashing what a match is about is charged for its text, beside reading it, and
/// once for all rules that match the same field.
#[test]
fn the_hash_of_a_match_is_charged_once() {
    use telltale_schema::observation::*;
    let selector = crate::v2::SelectorId::CompatToolName;
    for bytes in [100, 200] {
        let tool = ToolObservation::new().with_name("x".repeat(bytes)).unwrap();
        let source = SourceProvenance::new(
            IngestionMode::SessionStore,
            "claude_code",
            "claude.projects",
            Fidelity::FullNative,
        );
        let call = CanonicalObservationV2::builder(
            ObservationBody::Tool(tool),
            ObservationStage::ToolRequested,
            ObservedAt::new("2026-10-06T12:00:00Z").unwrap(),
            source.unwrap().with_native_id("synthetic").unwrap(),
        );
        let reported = FactMetadata::new(FactProvenance::Reported, Sensitivity::Normal).unwrap();
        let call = call.fact_metadata("tool.name", reported).build().unwrap();
        let used = |budget: &RetentionBudget| {
            let used = &budget.work_bytes;
            used.load(std::sync::atomic::Ordering::Relaxed)
        };
        let mut reading = RetentionBudget::new();
        let read = read_evidence(selector, &call, &mut reading, |_, _| Ok(()));
        assert_eq!(read.unwrap(), Some(()));

        let (mut hashing, mut material) = (RetentionBudget::new(), Material::default());
        material.hash(selector, &call, &mut hashing).unwrap();
        let first = used(&hashing);
        assert_eq!(first, used(&reading) + bytes);
        material.hash(selector, &call, &mut hashing).unwrap();
        assert_eq!(used(&hashing), first);
    }
}

#[test]
fn a_rule_with_an_unknown_target_does_not_compile() {
    for targets in [
        &["prompt"][..],
        &["command", "prompt"],
        &["prompt", "command"],
        &["tool.name"],
        &["compat.v1.command"],
        &[""],
    ] {
        assert_eq!(
            compile_rule(
                &rule(targets),
                &bundled(),
                &native(),
                &mut Default::default()
            )
            .unwrap_err(),
            RuleCompileError::UnknownTarget,
            "{targets:?}"
        );
    }
}

#[test]
fn a_rule_with_more_than_sixty_four_matchers_does_not_compile() {
    assert!(
        compile_rule(
            &rule(&["command"; MAX_RULE_MATCHERS]),
            &bundled(),
            &native(),
            &mut Default::default()
        )
        .is_ok()
    );
    assert_eq!(
        compile_rule(
            &rule(&["command"; MAX_RULE_MATCHERS + 1]),
            &bundled(),
            &native(),
            &mut Default::default()
        )
        .unwrap_err(),
        RuleCompileError::InvalidMetadata
    );
    // An unknown target is still reported first.
    let mut targets = vec!["command"; MAX_RULE_MATCHERS + 1];
    targets.push("prompt");
    assert_eq!(
        compile_rule(
            &rule(&targets),
            &bundled(),
            &native(),
            &mut Default::default()
        )
        .unwrap_err(),
        RuleCompileError::UnknownTarget
    );
}

#[test]
fn a_rule_with_no_matcher_or_a_bad_pattern_does_not_compile() {
    assert_eq!(
        compile_rule(&rule(&[]), &bundled(), &native(), &mut Default::default()).unwrap_err(),
        RuleCompileError::InvalidRule
    );
    for pattern in ["[".to_owned(), "x".repeat(MAX_PATTERN_BYTES + 1)] {
        // A bad pattern is reported before an unknown target.
        for target in ["command", "prompt"] {
            let mut selection = rule(&[target]);
            selection.matchers[0].regex = pattern.clone();
            let mut exclusion = rule(&[target]);
            exclusion.matchers[0].exclusion_regex = Some(pattern.clone());
            for rule in [selection, exclusion] {
                assert_eq!(
                    compile_rule(&rule, &bundled(), &native(), &mut Default::default())
                        .unwrap_err(),
                    RuleCompileError::InvalidMetadata
                );
            }
        }
    }
}

/// One record of a call, by its message, its place there, its ID and its tool.
fn call_record(
    stage: ObservationStage,
    (message, child, call, tool): (&str, u32, &str, &str),
) -> CanonicalObservationV2 {
    use telltale_schema::observation::{
        CorrelationId, CorrelationIds, FactMetadata, Fidelity, IngestionMode, ObservedAt,
        SourceProvenance, ToolObservation,
    };
    let source = SourceProvenance::new(
        IngestionMode::SessionStore,
        "synthetic",
        "synthetic.store",
        Fidelity::PartialStructured,
    );
    let mut builder = CanonicalObservationV2::builder(
        ObservationBody::Tool(
            ToolObservation::new()
                .with_name(tool)
                .unwrap()
                .with_result(JsonValue::string("ok")),
        ),
        stage,
        ObservedAt::new("2026-09-17T00:00:00Z").unwrap(),
        source.unwrap().with_native_id(message).unwrap(),
    )
    .session_id(CorrelationId::source_reported("synthetic").unwrap())
    .correlation(CorrelationIds::new().with_call_id(CorrelationId::source_reported(call).unwrap()))
    .child_ordinal(child);
    for fact in ["tool.name", "tool.result"] {
        builder = builder.fact_metadata(fact, FactMetadata::reported().unwrap());
    }
    builder.build().unwrap()
}

#[test]
fn only_a_later_record_of_the_same_call_with_the_same_text_repeats_its_request() {
    use super::super::SelectorId as Id;
    let one = ("message", 1, "call", "shell");
    let command = vec![Id::CompatCommand.as_str().to_owned()];
    let matched = |at, fields: &[String]| Unheld::new(at, fields).unwrap();
    let mut requests = RequestMatches::default();
    let mut repeated = |stage, call, at, fields: &[String], text: u8| {
        requests.repeated(&call_record(stage, call), matched(at, fields), [text; 16])
    };
    let (asked, ended) = (
        ObservationStage::ToolRequested,
        ObservationStage::ToolResultReturned,
    );
    // Nothing asked for it yet.
    assert_eq!(repeated(ended, one, 3, &command, 7), None);
    assert_eq!(repeated(asked, one, 4, &command, 7), None);
    for later in [ended, ObservationStage::ToolExecutionCompleted] {
        assert_eq!(repeated(later, one, 9, &command, 7), Some(4));
    }
    assert_eq!(repeated(ended, one, 9, &command, 8), None);
    for other in [
        ("other", 1, "call", "shell"),
        ("message", 2, "call", "shell"),
        ("message", 1, "other", "shell"),
        ("message", 1, "call", "other"),
    ] {
        assert_eq!(repeated(ended, other, 9, &command, 7), None, "{other:?}");
    }
    // A match that rests on the result too.
    let with_result = [command, vec![Id::CompatToolResult.as_str().to_owned()]].concat();
    assert_eq!(repeated(ended, one, 9, &with_result, 7), None);
}
