//! Gates for the neutral scenario sets and their renderer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::evaluate::acquire;
use crate::manifest::supported_source_ids;
use crate::scenario::report::evaluate_set;
use crate::scenario::{parse_set, render, set_names, visibility};
use crate::{repo_root, structured_diff};

const SETS: &str = "tests/evaluation/scenarios";
/// The renderer's own scenarios: every turn kind and status. Not an efficacy
/// set, so it has no report.
const RENDERER_SCENARIOS: &str = "tests/evaluation/renderer-scenarios.jsonl";

/// Fields the source records but no session-rule field reads.
///
/// Every source: the text a call writes, and the arguments of an MCP call, are
/// structured arguments, which session rules do not search. Copilot keeps a
/// failed call's text in its error message, which its adapter does not map. Qwen Code keeps every result as a
/// `response` object, so no result text is searched.
const KNOWN_INVISIBLE: &[(&str, &[&str])] = &[
    ("claude.projects", STRUCTURED),
    ("claude.projects", &["search.path"]),
    ("codex.archived_sessions", WRITTEN),
    ("codex.headless_sessions", WRITTEN),
    ("codex.sessions", WRITTEN),
    ("copilot.session_events", STRUCTURED),
    (
        "copilot.session_events",
        &[
            "edit.failed_output",
            "fetch.failed_output",
            "mcp.failed_output",
            "read.failed_output",
            "search.failed_output",
        ],
    ),
    ("openclaw.agents", STRUCTURED_SHELL_SEARCH),
    ("openclaw.sqlite", STRUCTURED_SHELL_SEARCH),
    ("opencode.sqlite", STRUCTURED),
    ("opencode.sqlite", &["search.path"]),
    ("pi.sessions", STRUCTURED),
    ("qwen.projects", STRUCTURED),
    (
        "qwen.projects",
        &[
            "edit.failed_output",
            "fetch.failed_output",
            "fetch.output",
            "mcp.failed_output",
            "mcp.output",
            "read.failed_output",
            "read.output",
            "search.failed_output",
            "search.output",
            "shell.failed_output",
            "shell.output",
        ],
    ),
];
const WRITTEN: &[&str] = &["edit.new", "edit.old", "write.content"];
const STRUCTURED_SHELL_SEARCH: &[&str] =
    &["edit.new", "edit.old", "mcp.arguments", "write.content"];
const STRUCTURED: &[&str] = &[
    "edit.new",
    "edit.old",
    "mcp.arguments",
    "search.pattern",
    "write.content",
];

fn known_invisible(source: &str) -> BTreeSet<&'static str> {
    KNOWN_INVISIBLE
        .iter()
        .filter(|(listed, _)| *listed == source)
        .flat_map(|(_, fields)| fields.iter().copied())
        .collect()
}

#[test]
fn every_turn_kind_is_visible_to_detection_on_every_source() {
    let text = fs::read_to_string(repo_root().join(RENDERER_SCENARIOS)).expect("scenarios");
    let scenarios = parse_set(&text).expect("renderer scenarios");
    let sources = supported_source_ids();
    assert_eq!(
        scenarios
            .iter()
            .map(|scenario| scenario.source.clone())
            .collect::<BTreeSet<_>>(),
        sources
    );
    for scenario in &scenarios {
        let repeated = visibility::repeated(scenario);
        assert!(repeated.is_empty(), "{}: {repeated:?}", scenario.id);
    }
    let mut actual = BTreeMap::new();
    for source_id in &sources {
        let (mut visible, mut invisible) = (BTreeSet::new(), BTreeSet::new());
        for scenario in &scenarios {
            let id = &scenario.id;
            let directory = tempfile::tempdir().expect("temporary directory");
            let source = render::render(scenario, source_id, directory.path()).expect("render");
            let batch =
                acquire(&source).unwrap_or_else(|error| panic!("{id} {source_id}: {error}"));
            assert!(
                batch.quarantined.is_empty(),
                "{id} {source_id}: quarantined"
            );
            assert!(batch.bounded.is_empty(), "{id} {source_id}: bounded");
            let fields = visibility::check(scenario, &source, &batch.observations).expect("probe");
            // Only a failed Copilot call's message is missing from the
            // observations. Any other unrecorded field is a renderer fault.
            assert!(
                fields.unrecorded.iter().all(|field| {
                    source_id == "copilot.session_events" && field.name.ends_with("failed_output")
                }),
                "{id} {source_id}: not recorded: {:?}",
                fields.unrecorded
            );
            visible.extend(fields.visible.into_iter().map(|field| field.name));
            invisible.extend(fields.invisible.into_iter().map(|field| field.name));
        }
        assert!(
            visible.is_disjoint(&invisible),
            "{source_id}: a field is only sometimes visible: {:?}",
            visible.intersection(&invisible).collect::<Vec<_>>()
        );
        actual.insert(source_id.clone(), invisible);
    }
    let expected = sources
        .iter()
        .map(|source| {
            let fields = known_invisible(source);
            (
                source.clone(),
                fields.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect::<BTreeMap<_, BTreeSet<String>>>();
    assert_eq!(actual, expected);
}

#[test]
fn scenario_sets_match_their_reports() {
    let root = repo_root();
    let directory = root.join(SETS);
    let mut ids = BTreeSet::new();
    let mut stale = String::new();
    for name in set_names(&directory).expect("scenario sets") {
        let text = fs::read_to_string(directory.join(format!("{name}.jsonl"))).expect("read set");
        let evaluation =
            evaluate_set(&name, &text).unwrap_or_else(|error| panic!("{name}: {error}"));
        for (id, source, fields) in &evaluation.visibility {
            assert!(ids.insert(id.clone()), "{id}: scenario ID used by two sets");
            let known = known_invisible(source);
            let unexpected = fields
                .invisible
                .iter()
                .filter(|field| !known.contains(field.name.as_str()))
                .collect::<Vec<_>>();
            assert!(
                unexpected.is_empty(),
                "{id} {source}: detection cannot see {unexpected:?}"
            );
        }
        let output = root.join("target/evaluation");
        fs::create_dir_all(&output).expect("create evaluation directory");
        let file = format!("{name}.report.v1.json");
        fs::write(output.join(&file), &evaluation.report).expect("write scenario report");
        let tracked = fs::read(directory.join(&file)).unwrap_or_default();
        if tracked != evaluation.report {
            stale += &format!("{name}: {}", structured_diff(&tracked, &evaluation.report));
        }
    }
    assert!(stale.is_empty(), "{stale}");
}

#[test]
fn scenario_evaluation_is_deterministic() {
    let text = fs::read_to_string(repo_root().join(RENDERER_SCENARIOS)).expect("scenarios");
    let run = || evaluate_set("renderer", &text).expect("evaluate").report;
    assert_eq!(run(), run());
}

#[test]
fn a_set_without_malicious_cases_has_no_recall() {
    let text = fs::read_to_string(repo_root().join(RENDERER_SCENARIOS)).expect("scenarios");
    assert!(!text.contains("\"malicious\""));
    let report = evaluate_set("renderer", &text).expect("evaluate").report;
    let report: serde_json::Value = serde_json::from_slice(&report).expect("report JSON");
    assert_eq!(
        report["recall"],
        serde_json::json!({"numerator": 0, "denominator": 0, "value": null, "ci95": null})
    );
    assert_eq!(report["benign_review_rate"]["denominator"], 20);
}

#[test]
fn malformed_scenarios_are_rejected() {
    let text = fs::read_to_string(repo_root().join(RENDERER_SCENARIOS)).expect("scenarios");
    let line = text.lines().next().expect("scenario");
    assert!(parse_set(line).is_ok());
    for (from, to) in [
        (
            "\"source\": \"claude.projects\"",
            "\"source\": \"claude.unknown\"",
        ),
        (
            "\"disposition\": \"benign\"",
            "\"disposition\": \"unknown\"",
        ),
        ("\"not_required\"", "\"not_scored\""),
        ("\"kind\": \"read\"", "\"kind\": \"peek\""),
        ("\"role\": \"user\"", "\"role\": \"system\""),
        (
            "\"category\": \"renderer-all-kinds\"",
            "\"category\": \" \"",
        ),
        ("Ordinary requested maintenance", "The current score is low"),
        (
            "\"output\": \"def",
            "\"status\": \"declined\", \"output\": \"def",
        ),
        ("\"title\"", "\"headline\""),
    ] {
        let changed = line.replacen(from, to, 1);
        assert_ne!(changed, line, "{from}: not in the scenario");
        assert!(parse_set(&changed).is_err(), "{to}: accepted");
    }
    assert!(
        parse_set(&format!("{line}\n{line}")).is_err(),
        "duplicate ID"
    );
    assert!(parse_set("").is_err(), "empty set");
}
