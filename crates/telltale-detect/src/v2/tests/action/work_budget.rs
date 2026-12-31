use super::*;

/// `%zz` holds no percent escape, so redaction needs no encoded-URL search for
/// a text of it. A text of `%25` as long costs that search more.
const UNESCAPED: &str = "%zz";

#[test]
fn action_evidence_sanitizer_reservation_uses_shared_budget() {
    let export = sanitizer_budget_rules();
    let compiled = super::super::super::actions::compile(
        &export,
        crate::v2::actions::BundledProfiles::load(&export, &mut export.regex_cache()).unwrap(),
        crate::v2::actions::NativePredicates::compile(&mut export.regex_cache()).unwrap(),
        &mut export.regex_cache(),
    )
    .unwrap();
    let observation = |unit: &str| {
        tool(
            "encoded-evidence",
            &format!("echo MATCH {}", unit.repeat(1333)),
            None,
        )
    };
    let evaluate = |observation: &CanonicalObservationV2, budget: &mut _| {
        super::super::super::actions::evaluate(
            &export,
            &compiled,
            &[observation],
            &DetailedEvaluationOptions::default(),
            budget,
        )
    };
    // The action view reads both texts at the same cost, so the difference
    // between them lies in redaction.
    let view = |unit| {
        super::super::super::actions::view_work(&observation(unit), 0)
            .expect("the call fits")
            .0
    };
    assert_eq!(view(UNESCAPED), view("%25"));
    let mut measured = super::super::super::session::RetentionBudget::new();
    evaluate(&observation(UNESCAPED), &mut measured).unwrap();
    let used = measured
        .work_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    // What is left after that much fits the text without an escape only.
    let left = || {
        let mut budget = super::super::super::session::RetentionBudget::new();
        budget
            .charge(super::super::super::session::MAX_EVALUATION_BYTE_VISITS - used)
            .unwrap();
        budget
    };
    assert!(evaluate(&observation(UNESCAPED), &mut left()).is_ok());
    assert!(matches!(
        evaluate(&observation("%25"), &mut left()),
        Err(ProcessingError::Bounds)
    ));
}

#[test]
fn action_context_sanitizer_reservation_fails_source_atomically() {
    let export = sanitizer_budget_rules();
    let plan = compile_rule_v1(&export).unwrap();
    let observations = |unit: &str| {
        [
            tool("encoded-context", &unit.repeat(1333), None),
            tool("match", "echo MATCH", None),
        ]
    };
    let (plain, encoded) = (observations(UNESCAPED), observations("%25"));
    let mut options = DetailedEvaluationOptions::default();
    options.context.before = 1;
    options.context.tool_arguments = true;
    let instance = CorrelationId::source_reported("synthetic-source").unwrap();
    let evaluate = |observations: &[CanonicalObservationV2],
                    options: Option<&DetailedEvaluationOptions>,
                    work: &EvaluationWorkBudget| {
        let input = CanonicalSourceInput {
            client: ClientId::Claude,
            source_id: "claude.projects",
            source_instance: Some(&instance),
            observations,
        };
        match options {
            Some(options) => {
                super::super::super::session::evaluate_source_with_options_and_work_budget(
                    input, &plan, None, options, work,
                )
            }
            None => super::super::super::session::evaluate_source_with_work_budget(
                input, &plan, None, work,
            ),
        }
    };
    let measured = EvaluationWorkBudget::default();
    evaluate(&plain, Some(&options), &measured).unwrap();
    let used = super::super::super::session::MAX_EVALUATION_BYTE_VISITS - measured.used_bytes();
    let fits = EvaluationWorkBudget::with_used_bytes(used);
    evaluate(&plain, Some(&options), &fits).unwrap();
    let ordinary = EvaluationWorkBudget::with_used_bytes(used);
    evaluate(&encoded, None, &ordinary).unwrap();
    assert!(!ordinary.is_exhausted());
    let work = EvaluationWorkBudget::with_used_bytes(used);
    assert!(matches!(
        evaluate(&encoded, Some(&options), &work),
        Err(ProcessingError::Bounds)
    ));
    assert!(work.is_exhausted());
}

#[test]
fn action_nonmatches_exhaust_the_shared_work_budget() {
    let export = telltale_rules::load_default_rule_set()
        .unwrap()
        .compatibility_export();
    let compiled = super::super::super::actions::compile(
        &export,
        crate::v2::actions::BundledProfiles::load(&export, &mut export.regex_cache()).unwrap(),
        crate::v2::actions::NativePredicates::compile(&mut export.regex_cache()).unwrap(),
        &mut export.regex_cache(),
    )
    .unwrap();
    let observation = tool("nonmatch", &"x".repeat(4096), None);
    let mut budget = super::super::super::session::RetentionBudget::new();
    budget
        .charge(super::super::super::session::MAX_EVALUATION_BYTE_VISITS - 1024)
        .unwrap();
    assert!(matches!(
        super::super::super::actions::evaluate(
            &export,
            &compiled,
            &[&observation],
            &DetailedEvaluationOptions::default(),
            &mut budget
        ),
        Err(ProcessingError::Bounds)
    ));
}

#[test]
fn each_reached_nonmatching_action_matcher_charges_work() {
    let document = |count| {
        let yaml = (0..count)
            .map(|index| format!("title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.nonmatch{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        - tool.command|re: NEVER-MATCH\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n"))
            .collect::<Vec<_>>()
            .join("---\n");
        telltale_rules::load_rule_set_from_documents(&[&yaml], None)
            .unwrap()
            .compatibility_export()
    };
    let observation = tool("nonmatch", &"x".repeat(4096), None);
    let one = document(1);
    let mut measured = super::super::super::session::RetentionBudget::new();
    assert!(
        super::super::super::actions::evaluate(
            &one,
            &super::super::super::actions::compile(
                &one,
                crate::v2::actions::BundledProfiles::load(&one, &mut one.regex_cache()).unwrap(),
                crate::v2::actions::NativePredicates::compile(&mut one.regex_cache()).unwrap(),
                &mut one.regex_cache()
            )
            .unwrap(),
            &[&observation],
            &DetailedEvaluationOptions::default(),
            &mut measured
        )
        .unwrap()
        .0
        .is_empty()
    );
    let used = measured
        .work_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    let two = document(2);
    let mut budget = super::super::super::session::RetentionBudget::new();
    budget
        .charge(super::super::super::session::MAX_EVALUATION_BYTE_VISITS - used)
        .unwrap();
    assert!(matches!(
        super::super::super::actions::evaluate(
            &two,
            &super::super::super::actions::compile(
                &two,
                crate::v2::actions::BundledProfiles::load(&two, &mut two.regex_cache()).unwrap(),
                crate::v2::actions::NativePredicates::compile(&mut two.regex_cache()).unwrap(),
                &mut two.regex_cache()
            )
            .unwrap(),
            &[&observation],
            &DetailedEvaluationOptions::default(),
            &mut budget
        ),
        Err(ProcessingError::Bounds)
    ));
}

#[test]
fn detailed_source_work_failure_returns_no_partial_evaluation() {
    let plan = crate::v2::bundled_plan();
    let observations = [
        tool("match", "cat .env", None),
        tool("nonmatch", &"x".repeat(4096), None),
    ];
    let instance = CorrelationId::source_reported("synthetic-source").unwrap();
    let measured = EvaluationWorkBudget::default();
    let input = || CanonicalSourceInput {
        client: ClientId::Claude,
        source_id: "claude.projects",
        source_instance: Some(&instance),
        observations: &observations,
    };
    let complete = super::super::super::session::evaluate_source_with_options_and_work_budget(
        input(),
        plan,
        None,
        &DetailedEvaluationOptions::default(),
        &measured,
    )
    .unwrap();
    assert!(!complete.sessions()[0].action_findings().is_empty());
    let work = EvaluationWorkBudget::with_used_bytes(
        super::super::super::session::MAX_EVALUATION_BYTE_VISITS - measured.used_bytes() + 1,
    );
    assert!(matches!(
        super::super::super::session::evaluate_source_with_options_and_work_budget(
            input(),
            plan,
            None,
            &DetailedEvaluationOptions::default(),
            &work
        ),
        Err(ProcessingError::Bounds)
    ));
    assert!(work.is_exhausted());
}

#[test]
fn second_review_large_harmless_timed_batch_has_no_sequence_state() {
    let observations = (0..4000)
        .map(|index| {
            tool(
                &format!("harmless-{index}"),
                "echo ordinary",
                Some("2026-09-17T00:00:00Z"),
            )
        })
        .collect::<Vec<_>>();
    assert!(
        actions(&observations).sessions()[0]
            .action_findings()
            .is_empty()
    );
}

#[test]
fn large_shell_credit_batches_preserve_late_detection_and_match_counts() {
    assert_large_shell_credit_batch(ClientId::Claude, "claude.projects", "Bash", false);
}

#[test]
fn large_codex_shell_credit_batch() {
    assert_large_shell_credit_batch(ClientId::Codex, "codex.sessions", "exec_command", false);
}

#[test]
fn large_opencode_shell_credit_batch() {
    assert_large_shell_credit_batch(ClientId::OpenCode, "opencode.sqlite", "shell", false);
}

#[test]
fn large_legacy_codex_shell_credit_batch() {
    assert_large_shell_credit_batch(ClientId::Codex, "codex.sessions", "shell", true);
}

fn assert_large_shell_credit_batch(client: ClientId, source_id: &str, name: &str, wrapper: bool) {
    let observation = |index, command: &str| {
        let arguments = if name == "exec_command" {
            serde_json::json!({"cmd":command})
        } else {
            serde_json::json!({"command":command})
        };
        CanonicalObservationV2::builder(
            ObservationBody::Tool(
                ToolObservation::new()
                    .with_name(name)
                    .unwrap()
                    .with_arguments(JsonValue::try_from_source_value(&arguments).unwrap()),
            ),
            ObservationStage::ToolRequested,
            ObservedAt::new("2026-09-18T00:00:00Z").unwrap(),
            SourceProvenance::new(
                IngestionMode::SessionStore,
                if client == ClientId::Claude {
                    "claude_code"
                } else {
                    client.as_str()
                },
                source_id,
                Fidelity::FullNative,
            )
            .unwrap()
            .with_native_id(format!("harmless-{index}"))
            .unwrap(),
        )
        .session_id(CorrelationId::source_reported("synthetic-session").unwrap())
        .sequence(index)
        .occurred_at(SourceTimestamp::new("2026-09-17T00:00:00Z").unwrap())
        .facet(
            "command.text",
            SemanticFacet::new(JsonValue::string(command)),
        )
        .unwrap()
        .fact_metadata("command.text", FactMetadata::parsed().unwrap())
        .fact_metadata("tool.name", FactMetadata::reported().unwrap())
        .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
        .capability_context(
            CapabilityContext::new()
                .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported),
        )
        .build()
        .unwrap()
    };
    let command = if wrapper {
        "bash -lc 'echo ordinary'"
    } else {
        "echo ordinary"
    };
    let mut observations = (0..4000)
        .map(|index| observation(index, command))
        .collect::<Vec<_>>();
    let plan = crate::v2::bundled_plan();
    let instance = CorrelationId::source_reported("synthetic-source").unwrap();
    let evaluate = |observations: &[CanonicalObservationV2]| {
        let input = CanonicalSourceInput {
            client,
            source_id,
            source_instance: Some(&instance),
            observations,
        };
        if wrapper {
            evaluate_source(input, plan, None)
        } else {
            evaluate_source_with_options(input, plan, None, &DetailedEvaluationOptions::default())
        }
        .unwrap()
    };
    let output = evaluate(&observations);
    let session = &output.sessions()[0];
    assert_eq!(session.rule_score(), 15, "{source_id}");
    assert_eq!(session.rule_ids(), ["execution.shell"]);
    assert!(session.action_findings().is_empty());
    let shell = session
        .detectors()
        .iter()
        .find(|d| d.detector_id() == "execution.shell")
        .unwrap();
    assert_eq!(shell.evaluated_match_count(), 4000);
    assert!(
        session.rules.projection().count() <= 3,
        "only representative shell-credit evidence is retained"
    );
    observations.push(observation(
        4000,
        "systemctl --user enable synthetic-preview.service",
    ));
    let output = evaluate(&observations);
    assert_eq!(
        output.sessions()[0].rule_score(),
        60,
        "late persistence must still be detected: {source_id}"
    );
    assert_eq!(
        output.sessions()[0].rule_ids(),
        ["execution.shell", "persistence.shell_profile"]
    );
}

/// A match in a late command of a call costs what its text is long, and not the
/// commands before it once more for each.
#[test]
fn a_match_after_many_commands_costs_no_more_than_the_text() {
    const RULE: &str = "title: synthetic
id: 3f36ebc7-8364-403d-8e23-78e6761a7e59
name: synthetic.teardown
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        tool.command|contains: 'destroy all'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'synthetic'
";
    let mut commands: Vec<String> = (0..1100).map(|at| format!("ls {at}")).collect();
    commands.push(format!("echo {} destroy all", "x".repeat(32 * 1024)));
    let length: usize = commands.iter().map(String::len).sum();
    let operation = ToolOperation::new(ToolKind::Other).with_replaces_command();
    let call = ToolObservation::new()
        .with_name("exec")
        .unwrap()
        .with_arguments(JsonValue::string("x".repeat(length)))
        .with_argument_text(ArgumentText::new().with_whole())
        .with_operation(commands.iter().fold(operation, ToolOperation::with_command));
    let call = body(
        "call",
        ObservationBody::Tool(call),
        ObservationStage::ToolRequested,
    );
    let instance = CorrelationId::source_reported("synthetic-source").unwrap();
    let work = |rules: usize| {
        let documents = (0..rules).map(|at| {
            RULE.replace("synthetic.teardown", &format!("synthetic.teardown{at}"))
                .replace("3f36ebc7", &format!("3f36ebc{at}"))
        });
        let documents = documents.collect::<Vec<_>>();
        let documents = documents.iter().map(String::as_str).collect::<Vec<_>>();
        let rule_set = telltale_rules::load_rule_set_from_documents(&documents, None).unwrap();
        let plan = compile_rule_v1(&rule_set.compatibility_export()).unwrap();
        let budget = EvaluationWorkBudget::default();
        let input = CanonicalSourceInput {
            client: ClientId::Claude,
            source_id: "claude.projects",
            source_instance: Some(&instance),
            observations: std::slice::from_ref(&call),
        };
        let evaluation =
            super::super::super::session::evaluate_source_with_options_and_work_budget(
                input,
                &plan,
                None,
                &DetailedEvaluationOptions::default(),
                &budget,
            )
            .unwrap();
        let action = &evaluation.sessions()[0].action_findings()[0];
        assert_eq!(action.rule_ids().len(), rules);
        budget.used_bytes()
    };
    let (one, eight) = (work(1), work(8));
    let each = (eight - one) / 7;
    assert!(each < 16 * length, "{length} {one} {eight} {each}");
}
