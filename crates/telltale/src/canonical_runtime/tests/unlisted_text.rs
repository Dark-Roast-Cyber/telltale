//! A source without room to evaluate the long text of a tool that no table
//! lists is read as if that text could not be kept. Commands are inert data.
use super::*;
use serde_json::{Value, json};
use telltale_detect::v2::{DetailedEvaluationOptions, ScanControl, ScanStop};
use telltale_schema::observation::{BoundDimension, BoundedTarget};

pub(super) const MCP: &str = "mcp__synthetic__shell";

/// Rules that each read every command: the first finds `needle`, the others
/// `routine`.
pub(in crate::canonical_runtime) fn rules(count: usize) -> RuleV1CompatibilityPlan {
    let documents = (0..count).map(|index| {
        let word = if index == 0 { "needle" } else { "routine" };
        format!(
            "title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.r{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        - tool.command|re: '{word}'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n"
        )
    });
    let document = documents.collect::<Vec<_>>().join("---\n");
    compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&[&document], None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap()
}

pub(super) fn call(session: &str, index: usize, name: &str, command: &str) -> Value {
    json!({"type": "assistant", "uuid": format!("{session}-{index}"), "sessionId": session,
        "timestamp": format!("2026-09-17T10:{:02}:{:02}Z", index / 60 % 60, index % 60),
        "message": {"role": "assistant", "content": [{"type": "tool_use",
            "id": format!("toolu-{session}-{index}"), "name": name, "input": {"command": command}}]}})
}

pub(super) fn long(end: &str) -> String {
    format!("routine {}{end}", "x ".repeat(28_000))
}

pub(super) fn stored(dir: &std::path::Path, rows: &[Value]) -> Source {
    let path = dir.join("session.jsonl");
    std::fs::write(
        &path,
        rows.iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>(),
    )
    .unwrap();
    source(path)
}

pub(super) fn context<'a>(
    rules: &'a RuleV1CompatibilityPlan,
    prior: &'a BaselineSnapshotStore,
) -> SourceContext<'a> {
    SourceContext {
        risk_thresholds: Default::default(),
        mcp_servers: &[],
        rules,
        pre_policy_rules: Some(rules),
        process: None,
        prior,
        baseline_deviation: Default::default(),
        tokenization: None,
        large_source_bytes: Default::default(),
    }
}

pub(super) fn scan(source: &Source, rules: &RuleV1CompatibilityPlan) -> SourceResult {
    let prior = BaselineSnapshotStore::default();
    let options = DetailedEvaluationOptions::default();
    process_source_detailed(source, clock(), None, context(rules, &prior), &options).unwrap()
}

/// Everything a scan reports, saves or resumes from, but the units left out.
pub(super) fn kept(result: &SourceResult) -> [String; 10] {
    // An event gets a random ID and the time it is made.
    let text = |mut text: String| {
        for (at, event) in result.events.iter().enumerate() {
            text = text.replace(&event.event_id, &format!("event {at}"));
        }
        text.lines()
            .filter(|line| !line.contains("ed_at\": "))
            .collect::<Vec<_>>()
            .join("\n")
    };
    [
        serde_json::to_string_pretty(&result.events).unwrap(),
        result
            .occurrences
            .iter()
            .map(|at| {
                format!(
                    "{} {:?} {:?}\n",
                    at.observation_id, at.timeline_index, at.rule_ids
                )
            })
            .collect(),
        format!("{:#?}", result.action_findings),
        format!("{:#?}", result.detection_matches),
        format!("{:?} {:?}", result.completion, result.visibility_limits),
        format!("{:?} {:?}", result.progress, result.window_bytes),
        format!("{:#?}", result.accounting),
        format!("{:#?}", result.baseline_replacement),
        format!("{:?} {:?}", result.omissions, result.bounded),
        format!("{:?}", result.policy_accounting),
    ]
    .map(text)
}

/// What a reading without the text gives, and nothing of the first one: events,
/// findings with their identities, activity, baselines and progress.
#[test]
fn only_the_reading_that_is_kept_shows() {
    let dir = tempdir().unwrap();
    let rows = (0..16).map(|index| call("s", index, MCP, &long("needle")));
    let rows = rows.chain([call("s", 16, "Bash", "routine step")]);
    let source = stored(dir.path(), &rows.collect::<Vec<_>>());
    let rules = rules(360);
    let result = scan(&source, &rules);

    let (resolved, instance) = verified_source(&source).unwrap();
    let options = AcquisitionOptions::new(clock())
        .with_transcript_positions(&TranscriptOrderBudget::default())
        .without_unlisted_text();
    let batch = acquire_resolved_source(&resolved, options).unwrap();
    let prior = BaselineSnapshotStore::default();
    let work = EvaluationWorkBudget::for_source(batch.source_scale).limiting_output();
    let without = finish_batch_with_work(
        &source,
        &instance,
        batch,
        context(&rules, &prior),
        Some(&DetailedEvaluationOptions::default()),
        &work,
    )
    .unwrap();
    for (result, without) in kept(&result).iter().zip(&kept(&without)) {
        assert_eq!(result, without);
    }
    assert!(!result.events.is_empty() && !result.action_findings.is_empty());

    // The match in the text that was left out is not lost without a word: its
    // calls are listed, as evaluated with a value replaced.
    assert!(!kept(&result)[0].contains("synthetic.r0"));
    assert!(result.quarantined.is_empty());
    let calls = result.bounded.iter().map(|unit| {
        assert_eq!(unit.target, BoundedTarget::Arguments);
        assert_eq!(unit.dimension, BoundDimension::StringBytes);
        unit.native_id.clone()
    });
    let expected = (0..16).map(|index| format!("s-{index}"));
    assert_eq!(calls.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    assert_eq!(
        result.accounting.coverage,
        telltale_sources::acquisition::AccountingCoverage::PartialSource
    );
}

/// Neither a source with room for the text nor one that passes another limit
/// goes without it.
#[test]
fn only_a_source_out_of_work_goes_without_long_text() {
    let dir = tempdir().unwrap();
    let text = long("needle");
    let few = [call("s", 0, MCP, &text)];
    let result = scan(&stored(dir.path(), &few), &rules(2));
    assert!(result.quarantined.is_empty() && result.bounded.is_empty());
    assert!(kept(&result)[0].contains("synthetic.r0"));

    let sessions = (0..MAX_EVALUATED_SESSIONS).map(|at| call(&format!("s{at}"), 0, "Bash", "x"));
    let rows = sessions.chain([call("last", 1, MCP, &text)]);
    let result = scan(&stored(dir.path(), &rows.collect::<Vec<_>>()), &rules(1));
    assert_eq!(result.sessions_left_out.count(), 1);
    assert!(result.quarantined.len() == 1 && result.bounded.is_empty());
    assert!(kept(&result)[0].contains("synthetic.r0"));
}

/// A stop between the two readings ends the scan with nothing of the first.
#[test]
fn a_stop_after_the_first_reading_reports_none_of_it() {
    let dir = tempdir().unwrap();
    let rows = (0..16).map(|index| call("s", index, MCP, &long("needle")));
    let source = stored(dir.path(), &rows.collect::<Vec<_>>());
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let control = ScanControl::new().with_cancellation(std::sync::Arc::clone(&flag));
    scan_control::arm_before_reread(move || flag.store(true, std::sync::atomic::Ordering::Release));
    let (rules, prior) = (rules(360), BaselineSnapshotStore::default());
    let stopped = process_source_detailed_controlled(
        &source,
        clock(),
        None,
        context(&rules, &prior),
        &DetailedEvaluationOptions::default(),
        &control,
    )
    .unwrap();
    scan_control::disarm_before_reread();
    scan_control::assert_stopped_without_findings(&stopped, ScanStop::Cancelled);
}

/// The first reading of a source of any size gives the counts of matches that
/// local policy filtered, or is not kept.
#[test]
fn the_first_reading_keeps_the_policy_comparison() {
    // Half of the allowance: such a source has no more for its first reading.
    const HALF: usize = 40 * 128 * 1024 * 1024;
    let dir = tempdir().unwrap();
    let source = stored(dir.path(), &[call("s", 0, MCP, &long("needle"))]);
    let (rules, prior) = (rules(8), BaselineSnapshotStore::default());
    let (resolved, instance) = verified_source(&source).unwrap();
    let large = telltale_schema::observation::SourceScale::for_source_bytes(40 * 1024 * 1024);
    let (mut kept, mut dropped) = (0, 0);
    let mut room = 1024;
    while room <= 1 << 30 {
        let work = EvaluationWorkBudget::for_source(large)
            .limiting_output()
            .failing_past_allowance();
        work.charge(HALF - room.min(HALF)).unwrap();
        let batch = acquire_resolved_source(&resolved, AcquisitionOptions::new(clock())).unwrap();
        let result = finish_batch_with_work(
            &source,
            &instance,
            batch,
            context(&rules, &prior),
            Some(&DetailedEvaluationOptions::default()),
            &work,
        );
        match result {
            Ok(result) => {
                let counts = result.policy_accounting;
                assert!(matches!(counts, Some(Ok(_))), "{room}: the counts are lost");
                kept += 1;
            }
            Err(_) => dropped += 1,
        }
        room += room / 4;
    }
    assert!(kept > 5 && dropped > 5, "{kept} {dropped}");
}

/// Only the counts of the policy depend on the comparison: a finished reading
/// without room for it is kept as it is, and its counts are unavailable.
#[test]
fn a_comparison_without_room_costs_the_counts_alone() {
    const ALLOWANCE: usize = 256 * 1024 * 1024;
    let dir = tempdir().unwrap();
    let source = stored(dir.path(), &[call("s", 0, MCP, &long("needle"))]);
    let (rules, prior) = (rules(8), BaselineSnapshotStore::default());
    let (resolved, instance) = verified_source(&source).unwrap();
    let mut outcomes = Vec::new();
    let mut results = Vec::new();
    let mut room = 1024;
    while room <= ALLOWANCE {
        let work = EvaluationWorkBudget::for_source(Default::default())
            .limiting_output()
            .failing_past_allowance();
        work.charge(ALLOWANCE - room).unwrap();
        let batch = acquire_resolved_source(&resolved, AcquisitionOptions::new(clock())).unwrap();
        let result = finish_batch_with_work(
            &source,
            &instance,
            batch,
            context(&rules, &prior),
            Some(&DetailedEvaluationOptions::default()),
            &work,
        );
        let mut counted = false;
        if let Ok(mut result) = result {
            counted = matches!(result.policy_accounting.take(), Some(Ok(_)));
            results.push(kept(&result));
        }
        outcomes.push((!results.is_empty(), counted));
        room += room / 4;
    }
    assert!(outcomes.is_sorted());
    outcomes.dedup();
    assert_eq!(outcomes, [(false, false), (true, false), (true, true)]);
    results.dedup();
    assert_eq!(results.len(), 1);
}
