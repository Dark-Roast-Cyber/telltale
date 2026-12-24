//! A source that needs more evaluation work than it has keeps what was scored:
//! it shows less, and names the units it could not score, instead of being lost.
use serde_json::{Value, json};
use std::collections::BTreeSet;
use telltale_core::{
    ClientId, DetailedEvaluationOptions, EvaluationCompletion, Pipeline, Source, SourceCoverage,
    SourceKind, SourceScan, VisibilityLimit,
};

/// Rules whose session scan of the rows below fits the work of their source.
const RULES: usize = 60;

fn call(session: &str, index: usize, command: &str) -> Value {
    let time = format!(
        "2026-09-17T{:02}:{:02}:{:02}Z",
        index / 3600,
        index / 60 % 60,
        index % 60
    );
    json!({"type": "assistant", "uuid": format!("{session}-{index}"), "sessionId": session,
        "timestamp": time, "message": {"role": "assistant", "content": [{"type": "tool_use",
            "id": format!("toolu-{session}-{index}"), "name": "Bash",
            "input": {"command": command}}]}})
}

/// A pipeline of `count` rules that each read the command of every call.
fn pipeline(count: usize) -> Pipeline {
    let documents = (0..count)
        .map(|index| {
            let (word, score) = if index == 0 { ("needle", 60) } else { ("routine", 1) };
            format!(
                "title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.r{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        - tool.command|re: '{word}'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: {score}\n    explanation: synthetic\n"
            )
        })
        .collect::<Vec<_>>();
    Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(documents.join("---\n"))
        .build()
        .unwrap()
}

/// A long call that only routine rules match.
fn long(session: &str, index: usize) -> Value {
    call(session, index, &format!("routine {}", "x ".repeat(28_000)))
}

fn source(root: &std::path::Path, rows: &[Value]) -> Source {
    let path = root.join("session.jsonl");
    let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
    std::fs::write(&path, text).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

/// A detailed scan of the rows, and a session scan.
fn scans(rows: &[Value], pipeline: &Pipeline) -> [SourceScan; 2] {
    let root = tempfile::tempdir().unwrap();
    let source = [source(root.path(), rows)];
    let options = DetailedEvaluationOptions::default();
    let mut detailed = pipeline.scan_sources_detailed(&source, &options).unwrap();
    let mut sessions = pipeline.scan_sessions(&source).unwrap();
    let scans = [detailed.remove(0), sessions.remove(0)];
    for scan in &scans {
        assert_eq!(scan.failure(), None);
    }
    scans
}

/// The rules and score of each session's detection.
fn detections(scan: &SourceScan) -> Vec<(String, Vec<String>, u64)> {
    scan.events
        .iter()
        .filter(|event| event.event_type == "detection")
        .map(|event| {
            (
                event.session_id.clone(),
                event.rule_ids.clone(),
                event.risk_score,
            )
        })
        .collect()
}

/// Finding every action again costs more than the source may use, and scoring
/// the calls does not.
#[test]
fn actions_give_way_to_scoring() {
    let rows = (0..14)
        .map(|index| long("work", index))
        .chain([call("work", 14, "needle")])
        .collect::<Vec<_>>();
    let [detailed, sessions] = scans(&rows, &pipeline(RULES));
    assert_eq!(detections(&detailed).len(), 1);
    assert_eq!(detections(&detailed), detections(&sessions));
    assert_eq!(sessions.completion, Some(EvaluationCompletion::Complete));
    assert!(detailed.quarantined().is_empty());
    // Not every call was read for its actions.
    assert_eq!(detailed.coverage(), Some(SourceCoverage::Partial));
    assert_eq!(sessions.coverage(), Some(SourceCoverage::WholeSource));
    assert_eq!(sessions.omissions().unread_observations, 0);
    assert!(detailed.omissions().unread_observations >= detailed.omissions().action_records);
    assert_eq!(
        detailed.visibility_limits(),
        [VisibilityLimit::ActionRecordsOmitted]
    );
    let shown = &detailed.action_findings;
    assert!(
        shown.len() > 1 && shown.len() < rows.len(),
        "{}",
        shown.len()
    );
    assert_eq!(
        detailed.omissions().action_records,
        rows.len() - shown.len()
    );
    // What contributes most is shown, though it is the last call.
    assert_eq!(shown.last().unwrap().rule_ids(), ["synthetic.r0"]);
}

/// Not every long call can be scored. What was scored is reported, and the rest
/// is named.
#[test]
fn a_source_out_of_scoring_work_is_partial() {
    let rows = [call("first", 0, "needle")]
        .into_iter()
        .chain((1..16).map(|index| long("work", index)))
        .chain([call("last", 16, "needle")])
        .collect::<Vec<_>>();
    for scan in scans(&rows, &pipeline(6 * RULES)) {
        let found = detections(&scan);
        let sessions = found.iter().map(|(session, ..)| session.as_str());
        assert_eq!(sessions.collect::<Vec<_>>(), ["first", "last", "work"]);
        for (session, rules, _) in &found {
            assert_eq!(
                rules.contains(&"synthetic.r0".to_owned()),
                session != "work"
            );
        }
        let left = scan.quarantined();
        assert!(!left.is_empty() && left.len() < 15, "{}", left.len());
        // Each is a row of the costly session, named once by its place.
        let places = left
            .iter()
            .map(|unit| {
                assert_eq!(unit.code, "evaluation_capacity_exceeded");
                assert_eq!(unit.session_id.as_deref(), Some("work"));
                unit.source_sequence
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(places.len(), left.len());
        assert_eq!(scan.coverage(), Some(SourceCoverage::Partial));
        assert!(
            scan.visibility_limits()
                .contains(&VisibilityLimit::DetectorNotEvaluated)
        );
    }
}

/// A call that no session rule matches is not chosen when actions are read for
/// some calls only, though it can be an action. It is counted.
#[test]
fn calls_without_a_session_match_are_counted_when_their_actions_are_not_read() {
    let unmatched = (0..3).map(|index| call("work", 14 + index, "echo done"));
    let rows = (0..14)
        .map(|index| long("work", index))
        .chain(unmatched)
        .collect::<Vec<_>>();
    let [detailed, _] = scans(&rows, &pipeline(RULES));
    let omissions = detailed.omissions();
    assert_eq!(
        omissions.action_records,
        14 - detailed.action_findings.len()
    );
    // A row is a message and a call.
    assert!(omissions.unread_observations >= omissions.action_records + 2 * 3);
    assert!(omissions.unread_observations <= 2 * rows.len());
    assert_eq!(detailed.coverage(), Some(SourceCoverage::Partial));
}
