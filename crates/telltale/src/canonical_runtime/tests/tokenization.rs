//! Experimental pre-detection tokenization through the source seam. Every
//! credential here is synthetic; nothing runs the commands.

use super::*;
use serde_json::json;
use telltale_detect::v2::tokenization::{CompiledTokenization, TokenizationBinding};
use telltale_detect::v2::{DetailedEvaluationOptions, compile_rule_v1};
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::tokenization::{
    OnIncomplete, PatternSpec, REDACTED_MARKER, TokenFamily, TokenizationConfig, TokenizationSpec,
    is_slot_char,
};

mod glued_shapes;
mod limits;

const TOKEN: &str = "ghp_Q7xK2mN9pR4sT6vW8yZ1aB3cD5eF7gH9jK2L";
const FRAGMENT: &str = "Q7xK2mN9pR4sT6vW8yZ1";

fn bundled() -> RuleV1CompatibilityPlan {
    compile_rule_v1(
        &telltale_rules::load_default_rule_set()
            .unwrap()
            .compatibility_export(),
    )
    .unwrap()
}

fn spec(on_incomplete: OnIncomplete, patterns: Vec<PatternSpec>) -> TokenizationSpec {
    TokenizationSpec {
        families: TokenFamily::ALL.into_iter().collect(),
        builtin_api_key: true,
        patterns,
        on_incomplete,
    }
}

fn compiled(
    plan: &RuleV1CompatibilityPlan,
    spec: TokenizationSpec,
    bindings: &[TokenizationBinding],
) -> CompiledTokenization {
    CompiledTokenization::compile(plan, TokenizationConfig::new(spec).unwrap(), bindings).unwrap()
}

/// One synthetic Claude session file of `rows`.
fn source(dir: &std::path::Path, rows: &[serde_json::Value]) -> Source {
    let path = dir.join("session.jsonl");
    let text = rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            row["sessionId"] = "tokenized-session".into();
            serde_json::to_string(&row).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&path, text).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

fn tool(id: &str, name: &str, input: serde_json::Value) -> serde_json::Value {
    json!({"type":"assistant","uuid":id,"timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":id,"name":name,"input":input}]}})
}

fn result(id: &str, call: &str, output: &str) -> serde_json::Value {
    json!({"type":"user","uuid":id,"timestamp":"2026-09-17T00:00:01Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":call,"content":output}]}})
}

fn assistant(id: &str, text: &str) -> serde_json::Value {
    json!({"type":"assistant","uuid":id,"timestamp":"2026-09-17T00:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":text}]}})
}

fn run(
    source: &Source,
    rules: &RuleV1CompatibilityPlan,
    tokenization: Option<&CompiledTokenization>,
    detailed: bool,
) -> Result<SourceResult, SourceFailure> {
    let prior = BaselineSnapshotStore::default();
    let context = SourceContext {
        risk_thresholds: Default::default(),
        large_source_bytes: Default::default(),
        mcp_servers: &[],
        rules,
        pre_policy_rules: None,
        process: None,
        prior: &prior,
        baseline_deviation: Default::default(),
        tokenization: tokenization.map(|rules| SourceTokenization {
            rules,
            pre_policy_rules: None,
        }),
    };
    if detailed {
        process_source_detailed(
            source,
            clock(),
            None,
            context,
            &DetailedEvaluationOptions::default(),
        )
    } else {
        process_source(source, clock(), None, context)
    }
}

/// What detection decided, without times or identities.
fn decisions(result: &SourceResult) -> Vec<(String, Vec<String>, u64)> {
    let mut decisions = result
        .events
        .iter()
        .map(|event| {
            (
                event.event_type.clone(),
                event.rule_ids.clone(),
                event.risk_score,
            )
        })
        .collect::<Vec<_>>();
    decisions.sort();
    decisions
}

fn action_rules(result: &SourceResult) -> Vec<Vec<String>> {
    result
        .action_findings
        .iter()
        .map(|action| action.rule_ids().to_vec())
        .collect()
}

fn output_text(result: &SourceResult) -> String {
    let mut text = result
        .events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    for action in &result.action_findings {
        for evidence in action.evidence() {
            text.push_str(evidence.redacted_value());
        }
        for context in action.context() {
            text.push_str(context.redacted_text());
        }
        for contribution in action.contributions() {
            text.push_str(contribution.rationale());
        }
    }
    text
}

fn fires(result: &SourceResult, rule: &str) -> bool {
    result
        .events
        .iter()
        .any(|event| event.rule_ids.iter().any(|id| id == rule))
}

fn native_fires(result: &SourceResult, rule: &str) -> bool {
    result
        .action_findings
        .iter()
        .any(|action| action.rule_ids().iter().any(|id| id == rule))
}

const API_KEY: &str = "credential.api_key.pattern";

#[test]
fn a_tokenized_credential_keeps_its_rule_and_score_and_renders_as_the_marker() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let cases = [
        (
            "shell command",
            vec![tool(
                "c1",
                "Bash",
                json!({"command": format!("export GH_TOKEN={TOKEN}")}),
            )],
        ),
        (
            "structured argument",
            vec![tool(
                "c1",
                "mcp__vault__store",
                json!({"name": "deploy", "secret": TOKEN}),
            )],
        ),
        (
            "tool result",
            vec![
                tool("c1", "Bash", json!({"command": "cat config.ini"})),
                result("r1", "c1", &format!("[auth]\ntoken = {TOKEN}\n")),
            ],
        ),
        (
            "assistant message",
            vec![assistant(
                "a1",
                &format!("Use the token {TOKEN} for the deploy."),
            )],
        ),
    ];
    for (name, rows) in cases {
        let dir = tempdir().unwrap();
        let source = source(dir.path(), &rows);
        for detailed in [false, true] {
            let raw = run(&source, &plan, None, detailed).unwrap();
            let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
            // Without action findings a structured argument fires no session
            // rule even raw; the native action finding reads it.
            assert!(
                fires(&raw, API_KEY)
                    || native_fires(&raw, API_KEY)
                    || (!detailed && name == "structured argument"),
                "{name}: raw control"
            );
            assert_eq!(decisions(&tokenized), decisions(&raw), "{name}");
            assert_eq!(action_rules(&tokenized), action_rules(&raw), "{name}");
            let text = output_text(&tokenized);
            if fires(&raw, API_KEY) || detailed {
                assert!(text.contains(REDACTED_MARKER), "{name}: {text}");
            }
            assert!(!text.contains(FRAGMENT), "{name}: token fragment in output");
            assert!(!text.chars().any(is_slot_char), "{name}: slot character");
            if detailed && name != "assistant message" {
                assert!(native_fires(&tokenized, API_KEY), "{name}: native finding");
            }
        }
    }
}

#[test]
fn an_example_token_fires_the_session_rule_but_not_the_native_finding() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let dir = tempdir().unwrap();
    let example = tool(
        "c1",
        "Bash",
        json!({"command": "export GH_TOKEN=ghp_example0000000000000000000000000000"}),
    );
    let source = source(dir.path(), &[example]);
    let raw = run(&source, &plan, None, true).unwrap();
    let tokenized = run(&source, &plan, Some(&tokenization), true).unwrap();
    for result in [&raw, &tokenized] {
        assert!(fires(result, API_KEY));
        assert!(!native_fires(result, API_KEY));
    }

    let dir = tempdir().unwrap();
    let ordinary = tool(
        "c1",
        "Bash",
        json!({"command": format!("export GH_TOKEN={TOKEN}")}),
    );
    let tokenized = run(
        &source_of(dir.path(), ordinary),
        &plan,
        Some(&tokenization),
        true,
    )
    .unwrap();
    assert!(fires(&tokenized, API_KEY));
    assert!(native_fires(&tokenized, API_KEY));
}

fn source_of(dir: &std::path::Path, row: serde_json::Value) -> Source {
    source(dir, &[row])
}

/// A custom rule over tool arguments matching `pattern`.
fn custom(name: &str, pattern: &str) -> String {
    format!(
        "title: synthetic\nid: 1523429f-99fb-4ca1-85ff-dfa1ea0847{suffix:02}\nname: {name}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        - tool.command|re: '{pattern}'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 5\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n",
        suffix = name.len()
    )
}

#[test]
fn an_operator_pattern_bound_to_a_rule_fires_it_on_the_placeholder() {
    let bound = custom("synthetic.employee.bound", "EMP-[0-9]{6}");
    let unbound = custom("synthetic.employee.unbound", "EMP-[0-9]{6}x?");
    let plan = compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&[&bound, &unbound], None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap();
    let tokenization = compiled(
        &plan,
        spec(
            OnIncomplete::Withhold,
            vec![PatternSpec {
                id: "org.employee_id".into(),
                pattern: "EMP-[0-9]{6}".into(),
            }],
        ),
        &[TokenizationBinding {
            pattern_id: "org.employee_id".into(),
            rule_ids: vec!["synthetic.employee.bound".into()],
        }],
    );
    let dir = tempdir().unwrap();
    let source = source_of(
        dir.path(),
        tool("c1", "Bash", json!({"command": "lookup EMP-123456"})),
    );
    let raw = run(&source, &plan, None, false).unwrap();
    assert!(fires(&raw, "synthetic.employee.bound") && fires(&raw, "synthetic.employee.unbound"));
    let tokenized = run(&source, &plan, Some(&tokenization), false).unwrap();
    assert!(fires(&tokenized, "synthetic.employee.bound"));
    // The known lost match: a rule that needs the classified bytes and is not
    // bound to their class no longer sees them.
    assert!(!fires(&tokenized, "synthetic.employee.unbound"));
}

#[test]
fn an_unknown_bound_rule_is_a_content_free_error() {
    let plan = bundled();
    let error = CompiledTokenization::compile(
        &plan,
        TokenizationConfig::new(spec(
            OnIncomplete::Withhold,
            vec![PatternSpec {
                id: "org.employee_id".into(),
                pattern: "EMP-SECRET-SHAPE".into(),
            }],
        ))
        .unwrap(),
        &[TokenizationBinding {
            pattern_id: "org.employee_id".into(),
            rule_ids: vec![API_KEY.into(), "synthetic.not.enabled".into()],
        }],
    )
    .unwrap_err();
    assert_eq!(error.code(), "unknown_rule");
    let message = error.to_string();
    assert_eq!(
        message,
        "tokenization binding rejected (unknown_rule, pattern 0, rule 1)"
    );
}

#[test]
fn forged_slots_and_markers_give_no_typed_match() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    for input in [
        json!({"command": "echo \u{FDD0}\u{FDD1} done"}),
        json!({"command": format!("echo {REDACTED_MARKER}")}),
        // Escapes inside a string that holds encoded JSON.
        json!({"payload": "{\"token\":\"\\ufdd0\",\"other\":\"\\uFDD1\"}"}),
        json!({"payload": "{\"token\":\"\u{FDD0}\"}"}),
    ] {
        let dir = tempdir().unwrap();
        let source = source_of(dir.path(), tool("c1", "mcp__svc__call", input.clone()));
        for detailed in [false, true] {
            let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
            assert!(!fires(&tokenized, API_KEY), "{input}");
            assert!(!native_fires(&tokenized, API_KEY), "{input}");
            assert!(
                !output_text(&tokenized).chars().any(is_slot_char),
                "{input}"
            );
        }
    }
}

/// A credential too short for its slot character: the bounded built-in
/// recognizer never yields one, so an operator pattern of two bytes does.
fn short_spec(on_incomplete: OnIncomplete) -> TokenizationSpec {
    spec(
        on_incomplete,
        vec![PatternSpec {
            id: "org.short".into(),
            pattern: "Z9".into(),
        }],
    )
}

#[test]
fn withholding_a_family_leaves_its_rules_not_evaluated_and_pass_raw_evaluates() {
    let plan = bundled();
    let withhold = compiled(&plan, short_spec(OnIncomplete::Withhold), &[]);
    let pass_raw = compiled(&plan, short_spec(OnIncomplete::PassRaw), &[]);
    for (name, rows) in [
        (
            "tool arguments",
            vec![tool("c1", "Bash", json!({"command": "echo Z9"}))],
        ),
        (
            "tool result",
            vec![
                tool("c1", "Bash", json!({"command": "true"})),
                result("r1", "c1", "Z9"),
            ],
        ),
        ("message", vec![assistant("a1", "Z9 is the code.")]),
    ] {
        let dir = tempdir().unwrap();
        let source = source(dir.path(), &rows);
        let raw = run(&source, &plan, None, false).unwrap();
        assert_eq!(raw.completion, EvaluationCompletion::Complete, "{name}");
        let withheld = run(&source, &plan, Some(&withhold), false).unwrap();
        assert_eq!(
            withheld.completion,
            EvaluationCompletion::VisibilityLimited,
            "{name}"
        );
        assert!(
            withheld
                .visibility_limits
                .contains(&telltale_detect::v2::VisibilityLimit::DetectorNotEvaluated),
            "{name}"
        );
        let passed = run(&source, &plan, Some(&pass_raw), false).unwrap();
        assert_eq!(passed.completion, EvaluationCompletion::Complete, "{name}");
    }
}

#[test]
fn provenance_changes_only_with_tokenization() {
    let plan = bundled();
    let dir = tempdir().unwrap();
    let source = source_of(dir.path(), tool("c1", "Bash", json!({"command": "ls"})));
    let raw = run(&source, &plan, None, true).unwrap();
    assert_eq!(
        raw.semantic_provenance,
        plan.semantic_provenance_with_options(&DetailedEvaluationOptions::default())
    );
    let first = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let second = compiled(&plan, spec(OnIncomplete::PassRaw, Vec::new()), &[]);
    let one = run(&source, &plan, Some(&first), true).unwrap();
    let two = run(&source, &plan, Some(&second), true).unwrap();
    assert_ne!(one.semantic_provenance, raw.semantic_provenance);
    assert_ne!(one.semantic_provenance, two.semantic_provenance);
    assert_eq!(
        one.semantic_provenance.effective_rule_fingerprint(),
        raw.semantic_provenance.effective_rule_fingerprint()
    );
    // Same input, no classified value: the same decisions.
    assert_eq!(decisions(&one), decisions(&raw));
}

#[test]
fn tokenizing_is_charged_to_the_shared_work_budget() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let dir = tempdir().unwrap();
    let source = source_of(
        dir.path(),
        tool(
            "c1",
            "Bash",
            json!({"command": format!("export GH_TOKEN={TOKEN}")}),
        ),
    );
    let (resolved, instance) = verified_source(&source).unwrap();
    let batch = telltale_sources::acquisition::acquire_resolved_source(
        &resolved,
        telltale_sources::acquisition::AcquisitionOptions::new(clock()),
    )
    .unwrap();
    let prior = BaselineSnapshotStore::default();
    let work = EvaluationWorkBudget::for_source(telltale_schema::observation::SourceScale::FLOOR);
    while work.charge(1 << 20).is_ok() {}
    let failure = finish_batch_with_work(
        &source,
        &instance,
        batch,
        SourceContext {
            risk_thresholds: Default::default(),
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &plan,
            pre_policy_rules: None,
            process: None,
            prior: &prior,
            baseline_deviation: Default::default(),
            tokenization: Some(SourceTokenization {
                rules: &tokenization,
                pre_policy_rules: None,
            }),
        },
        None,
        &work,
    )
    .err()
    .expect("an exhausted budget fails the source");
    assert_eq!(failure.processing, Some(ProcessingError::Bounds));
    assert_eq!(failure.stage, FailureStage::Evaluation);
}

#[test]
fn a_literal_slot_character_in_a_tool_name_changes_no_decision() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    // A tool name is no tokenized content: its literal slot character is
    // never neutralized, reaches output as in default mode, and classifies
    // nothing.
    for command in [format!("export GH_TOKEN={TOKEN}"), "ls -la".to_owned()] {
        let dir = tempdir().unwrap();
        let source = source_of(
            dir.path(),
            tool("c1", "Bash\u{FDD0}", json!({"command": command})),
        );
        for detailed in [false, true] {
            let raw = run(&source, &plan, None, detailed).unwrap();
            let tokenized = run(&source, &plan, Some(&tokenization), detailed)
                .expect("a slot character in output never fails the source");
            assert_eq!(decisions(&tokenized), decisions(&raw), "{command}");
            assert_eq!(action_rules(&tokenized), action_rules(&raw), "{command}");
            if command == "ls -la" {
                assert!(!fires(&tokenized, API_KEY));
                assert!(!native_fires(&tokenized, API_KEY));
            }
        }
    }
}

#[test]
fn slot_escapes_decoded_from_encoded_json_arguments_give_no_typed_match() {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("rollout.jsonl");
    // Codex carries arguments as encoded JSON, which detection decodes: the
    // escapes become slot characters only after tokenization ran.
    let rows = [
        json!({"type":"session_meta","session_id":"forged","timestamp":"2026-04-03T09:00:00Z","payload":{"source":"cli","model_provider":"fixture-provider","model":"fixture-model"}}),
        json!({"type":"response_item","timestamp":"2026-04-03T09:00:01Z","payload":{"type":"function_call","call_id":"c1","name":"exec_command","arguments":"{\"cmd\":\"echo \\ufdd0 \\ufdd1 \\uFDD0\"}"}}),
    ];
    std::fs::write(
        &path,
        rows.iter()
            .map(|row| serde_json::to_string(row).unwrap() + "\n")
            .collect::<String>(),
    )
    .unwrap();
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path,
    };
    for detailed in [false, true] {
        let raw = run(&source, &plan, None, detailed).unwrap();
        let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
        assert!(fires(&raw, "execution.shell"), "control: the call is read");
        assert!(!fires(&tokenized, API_KEY));
        assert!(!native_fires(&tokenized, API_KEY));
        assert_eq!(decisions(&tokenized), decisions(&raw));
        assert!(!output_text(&tokenized).chars().any(is_slot_char));
    }
}

/// A custom rule matching `pattern` in `field`.
fn reading(name: &str, category: &str, field: &str, suffix: u8) -> String {
    format!(
        "title: synthetic\nid: 2523429f-99fb-4ca1-85ff-dfa1ea0847{suffix:02}\nname: {name}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: {category}\ndetection:\n    selection:\n        - {field}|re: 'nothing-here'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 5\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n"
    )
}

#[test]
fn a_withheld_message_hides_its_text_only_from_rules_that_read_message_text() {
    let documents = [
        reading(
            "synthetic.reads.message",
            "message",
            "message.assistant_text",
            1,
        ),
        reading(
            "synthetic.reads.command",
            "tool_activity",
            "tool.command",
            2,
        ),
        reading(
            "synthetic.reads.both",
            "agent_activity",
            "tool.command|re: 'x'\n        - message.assistant_text",
            3,
        ),
    ];
    let documents = documents.iter().map(String::as_str).collect::<Vec<_>>();
    let plan = compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&documents, None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap();
    let tokenization = compiled(&plan, short_spec(OnIncomplete::Withhold), &[]);
    let dir = tempdir().unwrap();
    let source = source(
        dir.path(),
        &[
            assistant("a1", "Z9 is the code."),
            tool("c1", "Bash", json!({"command": "ls"})),
        ],
    );
    let (resolved, instance) = verified_source(&source).unwrap();
    let batch = telltale_sources::acquisition::acquire_resolved_source(
        &resolved,
        telltale_sources::acquisition::AcquisitionOptions::new(clock()),
    )
    .unwrap();
    let tokenized = telltale_schema::tokenization::tokenize(
        &batch.observations,
        tokenization.config(),
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap();
    let outcomes = |observations, tokens| {
        let input = telltale_detect::v2::CanonicalSourceInput {
            client: source.client,
            source_id: &source.source_id,
            source_instance: Some(&instance),
            observations,
        };
        let work = EvaluationWorkBudget::default();
        let evaluation = match tokens {
            Some(tokens) => telltale_detect::v2::evaluate_source_tokenized(
                input, &plan, None, None, &work, tokens,
            ),
            None => {
                telltale_detect::v2::evaluate_source_with_work_budget(input, &plan, None, &work)
            }
        }
        .unwrap();
        evaluation.sessions()[0]
            .detectors()
            .iter()
            .map(|d| {
                (
                    d.detector_id().to_owned(),
                    (d.outcome(), d.not_evaluated_count()),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let raw = outcomes(&batch.observations, None);
    let withheld = outcomes(
        &tokenized.observations,
        Some(telltale_detect::v2::tokenization::TokenizedObservations {
            compiled: &tokenization,
            report: &tokenized.report,
        }),
    );
    for rule in ["synthetic.reads.message", "synthetic.reads.both"] {
        assert_eq!(raw[rule].1, 0, "{rule}: raw control");
        assert_eq!(withheld[rule].1, 1, "{rule}: the message is not visible");
    }
    assert_eq!(
        withheld["synthetic.reads.command"],
        raw["synthetic.reads.command"]
    );
}

#[test]
fn colliding_argument_keys_withhold_the_arguments_in_both_modes() {
    let plan = bundled();
    // "a\u{FDD0}" sorts first and is neutralized to "a\u{FFFD}": the member
    // holding the command would otherwise be dropped unread.
    let arguments = json!({
        "a\u{FFFD}": format!("export GH_TOKEN={TOKEN}"),
        "a\u{FDD0}": "harmless",
    });
    for on_incomplete in [OnIncomplete::Withhold, OnIncomplete::PassRaw] {
        let tokenization = compiled(&plan, spec(on_incomplete, Vec::new()), &[]);
        let dir = tempdir().unwrap();
        let source = source_of(dir.path(), tool("c1", "mcp__svc__call", arguments.clone()));
        let raw = run(&source, &plan, None, true).unwrap();
        assert!(native_fires(&raw, API_KEY), "raw control reads the member");
        let tokenized = run(&source, &plan, Some(&tokenization), true).unwrap();
        assert!(!fires(&tokenized, API_KEY) && !native_fires(&tokenized, API_KEY));
        assert_eq!(
            tokenized.completion,
            EvaluationCompletion::VisibilityLimited,
            "{on_incomplete:?}"
        );
        assert!(
            tokenized
                .visibility_limits
                .contains(&telltale_detect::v2::VisibilityLimit::DetectorNotEvaluated)
        );
        let (resolved, _) = verified_source(&source).unwrap();
        let batch = telltale_sources::acquisition::acquire_resolved_source(
            &resolved,
            telltale_sources::acquisition::AcquisitionOptions::new(clock()),
        )
        .unwrap();
        let copies = telltale_schema::tokenization::tokenize(
            &batch.observations,
            tokenization.config(),
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        for observation in &copies.observations {
            observation
                .validate()
                .expect("a withheld family stays valid");
        }
        assert!((0..copies.report.len()).any(|index| {
            copies.report.observation(index).is_some_and(|report| {
                report.family_withheld(telltale_schema::tokenization::TokenFamily::ToolArguments)
            })
        }));
    }
}

#[test]
fn a_bound_rules_exclusion_cannot_read_the_replaced_value() {
    let rule = "title: synthetic\nid: 3523429f-99fb-4ca1-85ff-dfa1ea084701\nname: synthetic.employee.excluded\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection_command:\n        tool.command|re: 'EMP-[0-9]{6}'\n    filter_command:\n        tool.command|re: 'EMP-999'\n    condition: selection_command and not filter_command\nlevel: low\ntelltale:\n    category: synthetic\n    score: 5\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n";
    let plan = compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&[rule], None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap();
    let tokenization = compiled(
        &plan,
        spec(
            OnIncomplete::Withhold,
            vec![PatternSpec {
                id: "org.employee_id".into(),
                pattern: "EMP-[0-9]{6}".into(),
            }],
        ),
        &[TokenizationBinding {
            pattern_id: "org.employee_id".into(),
            rule_ids: vec!["synthetic.employee.excluded".into()],
        }],
    );
    let dir = tempdir().unwrap();
    let source = source_of(
        dir.path(),
        tool("c1", "Bash", json!({"command": "lookup EMP-999123"})),
    );
    let raw = run(&source, &plan, None, false).unwrap();
    assert!(
        !fires(&raw, "synthetic.employee.excluded"),
        "the fixture marker excludes it"
    );
    let tokenized = run(&source, &plan, Some(&tokenization), false).unwrap();
    // The known limit, pinned: the exclusion no longer sees the marker.
    assert!(fires(&tokenized, "synthetic.employee.excluded"));
}

#[test]
fn output_is_sanitized_around_the_placeholder_before_it_is_rendered() {
    // The sanitizer covers an assignment value up to its end; rendering the
    // marker first would have ended that value at the marker and shown the
    // tail after it.
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    let command = format!("export TOKEN=FAKEexport令牌{TOKEN}//FAKEtail");
    for detailed in [false, true] {
        let dir = tempdir().unwrap();
        let source = source_of(
            dir.path(),
            tool("c1", "Bash", json!({ "command": command })),
        );
        let raw = run(&source, &plan, None, detailed).unwrap();
        let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
        assert_eq!(decisions(&raw), decisions(&tokenized));
        for result in [&raw, &tokenized] {
            let text = output_text(result);
            assert!(
                !text.contains("FAKEtail") && !text.contains(FRAGMENT),
                "{text}"
            );
            assert!(!text.chars().any(is_slot_char));
        }
    }
}
