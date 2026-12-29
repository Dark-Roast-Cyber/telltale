//! What rules read of the ends of long results costs nothing else its evaluation.
//! Texts are inert data.
use super::unlisted_text::{MCP, call, context, kept, long, scan, stored};
use super::*;
use serde_json::{Value, json};
use telltale_detect::v2::DetailedEvaluationOptions;

fn rules(count: usize) -> RuleV1CompatibilityPlan {
    let documents = (0..count).map(|index| {
        format!(
            "title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.r{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        - tool.result|re: 'needle{index}x'\n    command:\n        - tool.command|re: 'needle{index}y'\n    condition: selection or command\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n"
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

fn result(index: usize, text: &str) -> Value {
    json!({"type": "user", "uuid": format!("result-{index}"), "sessionId": "s",
        "timestamp": format!("2026-09-17T11:00:{index:02}Z"),
        "message": {"role": "user", "content": [{"type": "tool_result",
            "tool_use_id": format!("toolu-s-{index}"), "content": text}]}})
}

fn rows(results: usize) -> Vec<Value> {
    let text = format!("needle1x\n{}needle2x", "word \n".repeat(11_000));
    let calls = [
        call("s", 0, MCP, &long("needle0y")),
        call("s", 1, "Bash", "needle1y"),
        result(1, "needle0x"),
    ];
    let results = (2..results + 2).map(|index| result(index, &text));
    calls.into_iter().chain(results).collect()
}

/// A source without work for all of it is read as if the ends were not kept: the same
/// events, findings, identities and progress, and long text of other calls stays.
#[test]
fn the_ends_go_first_and_alone() {
    let dir = tempdir().unwrap();
    let source = stored(dir.path(), &rows(40));
    let rules = rules(700);
    let result = scan(&source, &rules);

    let (resolved, instance) = verified_source(&source).unwrap();
    let options = AcquisitionOptions::new(clock())
        .with_transcript_positions(&TranscriptOrderBudget::default());
    let mut batch = acquire_resolved_source(&resolved, options).unwrap();
    let calls = batch.observations.iter_mut();
    calls.for_each(CanonicalObservationV2::drop_result_ends);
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
    let events = &kept(&result)[0];
    assert!(events.contains("synthetic.r0") && events.contains("synthetic.r1"));
    assert!(!events.contains("synthetic.r2"));
    // Each long result is listed, and the text of the other call is not.
    assert_eq!(result.bounded.len(), 40);
}

#[test]
fn a_source_with_room_keeps_the_ends() {
    let dir = tempdir().unwrap();
    let result = scan(&stored(dir.path(), &rows(3)), &rules(3));
    assert!(kept(&result)[0].contains("synthetic.r2"));
    assert_eq!(result.bounded.len(), 3);
}

/// A source that is read once and not held.
#[test]
fn a_large_source_leaves_the_ends_unread_and_listed() {
    let dir = tempdir().unwrap();
    let source = stored(dir.path(), &rows(3));
    let result = large::tests::as_large(|| scan(&source, &rules(3)));
    let events = &kept(&result)[0];
    assert!(events.contains("synthetic.r0") && !events.contains("synthetic.r2"));
    assert_eq!(result.bounded.len(), 3);
}

/// Two results of one call and time, of which one is long and keeps the line that the
/// other is, are not one action, and the short one keeps the identity it has alone.
#[test]
fn the_ends_take_no_identity_from_another_call() {
    let long = format!("needle1x\n{}", "x".repeat(70_000));
    let twin = |text: &str, uuid: &str| {
        let mut row = result(1, text);
        row["uuid"] = json!(uuid);
        row
    };
    let identities = |rows: &[Value]| {
        let dir = tempdir().unwrap();
        let findings = scan(&stored(dir.path(), rows), &rules(3)).action_findings;
        let ids = findings.iter().map(|finding| finding.replay_identity());
        ids.map(|id| id.map(|id| id.as_str().to_owned()))
            .collect::<Vec<_>>()
    };
    let short = twin("needle1x", "short");
    let alone = identities(std::slice::from_ref(&short));
    assert!(matches!(alone[..], [Some(_)]));
    let both = identities(&[short, twin(&long, "long")]);
    assert_eq!(both, [alone[0].clone(), None]);
}

/// Whoever reads the digests of what matched cannot try guesses of a text that is not
/// shown. A text that is shown has the digest it had.
#[test]
fn digests_tell_nothing_of_a_withheld_result() {
    let digests = |text: &str| {
        let dir = tempdir().unwrap();
        let result = scan(&stored(dir.path(), &[result(1, text)]), &rules(3));
        let [matches] = &result.detection_matches[..] else {
            panic!("one detection");
        };
        assert_eq!(matches.shown.len(), 1);
        (matches.rule_digests.clone(), matches.shown.clone())
    };
    let padding = "word \n".repeat(11_000);
    let long = |guess: &str| digests(&format!("needle1x {guess}\n{padding}"));
    assert_eq!(long("one"), long("two"));
    assert_ne!(digests("needle1x one"), digests("needle1x two"));
    assert_ne!(digests("needle1x one"), long("one"));
}

/// What is found in the ends costs nothing else its place in what is shown.
#[test]
fn the_ends_go_where_output_is_left_out() {
    let dir = tempdir().unwrap();
    let calls = (0..CALLS).map(|index| call("s", index, "Bash", "needle1y"));
    let mut rows = calls.collect::<Vec<_>>();
    let long = format!("needle2x\n{}", "word \n".repeat(11_000));
    rows.extend((0..40).map(|index| result(index, &long)));
    let source = stored(dir.path(), &rows);
    let rules = rules(3);
    let result = scan(&source, &rules);
    assert_eq!(result.action_findings.len(), CALLS);
    assert!(!kept(&result)[0].contains("synthetic.r2"));
    assert_eq!(result.bounded.len(), 40);
}

const CALLS: usize = 9_000;
