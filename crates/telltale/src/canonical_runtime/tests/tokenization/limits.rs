//! Where a recognized value can appear more than once, and what bounds
//! recognition. Every value here is synthetic.

use super::*;
use telltale_schema::observation::{JsonValue, ObservationBody};

/// A custom rule matching `pattern` in `field`.
fn rule(name: &str, category: &str, field: &str, pattern: &str, suffix: u8) -> String {
    format!(
        "title: synthetic\nid: 3523429f-99fb-4ca1-85ff-dfa1ea0847{suffix:02}\nname: {name}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: {category}\ndetection:\n    selection:\n        - {field}|re: '{pattern}'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 5\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n"
    )
}

fn plan_of(documents: &[String]) -> RuleV1CompatibilityPlan {
    let documents = documents.iter().map(String::as_str).collect::<Vec<_>>();
    compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&documents, None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap()
}

fn employee(pattern: &str) -> PatternSpec {
    PatternSpec {
        id: "org.employee_id".into(),
        pattern: pattern.into(),
    }
}

/// A Codex session whose completed web search holds `snippet` in a
/// structured result, which the source also flattens into searchable text.
fn codex_search(dir: &std::path::Path, snippet: &str) -> Source {
    let rows = [
        json!({"type":"session_meta","payload":{"id":"limits-session","session_id":"limits-session","history_mode":"paginated"}}),
        json!({"type":"event_msg","payload":{"type":"item_completed","thread_id":"limits-session","turn_id":"turn-a","item":{
            "type":"Extension","kind":"web.search","id":"call-search","query":"synthetic query",
            "action":{"type":"search","query":"synthetic query"},
            "results":[{"title":"synthetic result","snippet":snippet}],
            "content":[{"type":"Text","text":"synthetic"}]}}}),
    ];
    let path = dir.join("rollout.jsonl");
    let text: Vec<String> = rows.iter().map(|row| row.to_string()).collect();
    std::fs::write(&path, text.join("\n") + "\n").unwrap();
    Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path,
    }
}

/// The source's observations, tokenized under `compiled`.
fn tokenized_observations(
    source: &Source,
    compiled: &CompiledTokenization,
) -> Vec<telltale_schema::observation::CanonicalObservationV2> {
    let (resolved, _) = verified_source(source).unwrap();
    let batch = telltale_sources::acquisition::acquire_resolved_source(
        &resolved,
        telltale_sources::acquisition::AcquisitionOptions::new(clock()),
    )
    .unwrap();
    telltale_schema::tokenization::tokenize(&batch.observations, compiled.config(), &mut |_| {
        Ok::<_, ()>(())
    })
    .unwrap()
    .observations
}

fn strings(value: &JsonValue, into: &mut String) {
    match value {
        JsonValue::String(text) => into.push_str(text),
        JsonValue::Array(items) => items.iter().for_each(|item| strings(item, into)),
        JsonValue::Object(members) => members.iter().for_each(|(key, item)| {
            into.push_str(key);
            strings(item, into);
        }),
        _ => {}
    }
}

#[test]
fn a_value_in_a_structured_result_is_replaced_in_its_searchable_copy_too() {
    let value = "EMP-123456";
    let plan = plan_of(&[rule(
        "synthetic.employee.result",
        "tool_activity",
        "tool.result",
        "EMP-[0-9]{6}",
        1,
    )]);
    let tokenization = compiled(
        &plan,
        spec(OnIncomplete::Withhold, vec![employee(r"\bEMP-[0-9]{6}\b")]),
        &[TokenizationBinding {
            pattern_id: "org.employee_id".into(),
            rule_ids: vec!["synthetic.employee.result".into()],
        }],
    );
    let dir = tempdir().unwrap();
    let source = codex_search(dir.path(), &format!("lookup {value}"));

    let observations = tokenized_observations(&source, &tokenization);
    let mut searchable = 0;
    for observation in &observations {
        let ObservationBody::Tool(tool) = observation.body() else {
            continue;
        };
        let mut structured = String::new();
        if let Some(result) = tool.result() {
            strings(result, &mut structured);
        }
        assert!(!structured.contains(value), "structured: {structured}");
        if let Some(text) = tool.searchable_result() {
            searchable += 1;
            assert!(!text.contains(value), "searchable: {text}");
            assert!(text.contains('\u{FDD2}'), "searchable: {text}");
        }
    }
    assert_eq!(
        searchable, 1,
        "control: the source fills the searchable copy"
    );

    for detailed in [false, true] {
        let raw = run(&source, &plan, None, detailed).unwrap();
        assert!(fires(&raw, "synthetic.employee.result"), "raw control");
        let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
        assert!(
            fires(&tokenized, "synthetic.employee.result"),
            "the bound rule reads the searchable copy's placeholder"
        );
        let text = output_text(&tokenized);
        assert!(!text.contains(value), "output: {text}");
        assert!(!text.contains("123456"), "output: {text}");
    }
}

#[test]
fn a_literal_slot_character_in_a_tool_name_never_satisfies_a_bound_rule() {
    // Both rules can only match the placeholder: their own patterns match
    // nothing here. The tool name is identity, never tokenized content.
    let plan = plan_of(&[
        rule(
            "synthetic.bound.tool_name",
            "tool_activity",
            "tool.name",
            "NEVER-MATCHES-NAME",
            2,
        ),
        rule(
            "synthetic.bound.tool_kind",
            "tool_activity",
            "tool.kind",
            "NEVER-MATCHES-KIND",
            3,
        ),
        rule(
            "synthetic.bound.command",
            "tool_activity",
            "tool.command",
            "NEVER-MATCHES-COMMAND",
            4,
        ),
    ]);
    let tokenization = compiled(
        &plan,
        spec(OnIncomplete::Withhold, vec![employee(r"\bEMP-[0-9]{6}\b")]),
        &[TokenizationBinding {
            pattern_id: "org.employee_id".into(),
            rule_ids: vec![
                "synthetic.bound.tool_name".into(),
                "synthetic.bound.tool_kind".into(),
                "synthetic.bound.command".into(),
            ],
        }],
    );
    let dir = tempdir().unwrap();
    // Slot 2 is U+FDD2: the employee class's own slot, counted in this
    // observation because the command holds a real value of that class.
    let source = source_of(
        dir.path(),
        tool(
            "c1",
            "Bash\u{FDD2}",
            json!({"command": "lookup EMP-123456"}),
        ),
    );
    for detailed in [false, true] {
        let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
        for identity in ["synthetic.bound.tool_name", "synthetic.bound.tool_kind"] {
            assert!(
                !fires(&tokenized, identity),
                "{identity}, detailed {detailed}"
            );
            assert!(
                !native_fires(&tokenized, identity),
                "{identity}, detailed {detailed}"
            );
        }
        assert!(
            fires(&tokenized, "synthetic.bound.command"),
            "control: a content field still matches the placeholder"
        );
        if detailed {
            assert!(native_fires(&tokenized, "synthetic.bound.command"));
        }
    }
}
