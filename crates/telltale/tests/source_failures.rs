//! A source that fails a processing stage names the stage and its closed
//! reason through the public pipeline, beside the unchanged Event 3
//! `scanner_error`. Neither carries the source's path or text.
use serde_json::{Value, json};
use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, Source, SourceFailureStage, SourceKind,
};

/// One rule matching user text, so the number of matching messages sets what
/// its detector and detection event retain.
const NEEDLE_RULE: &str = "title: Synthetic needle\nid: 00000000-0000-4000-8000-000000000001\nname: synthetic.needle\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|contains: needle\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n";

fn row(kind: &str, index: usize, message: Value) -> Value {
    json!({"type": kind, "uuid": format!("{kind}-{index}"), "sessionId": "synthetic-session",
        "timestamp": "2026-09-17T00:00:00Z", "message": message})
}

fn user(index: usize) -> Value {
    row("user", index, json!({"role": "user", "content": "needle"}))
}

/// A call to a tool with its own 4,000-byte name.
fn call(index: usize) -> Value {
    let name = format!("{index:05}{}", "T".repeat(4_000));
    let content = json!([{"type": "tool_use", "id": format!("toolu-{index}"), "name": name,
        "input": {"command": "ls"}}]);
    row(
        "assistant",
        index,
        json!({"role": "assistant", "content": content}),
    )
}

#[test]
fn each_failed_processing_stage_names_its_closed_reason() {
    use SourceFailureStage::{Activity, Evaluation, Projection, SourceScope};
    let pipeline = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(NEEDLE_RULE)
        .build()
        .unwrap();
    let bounds = "canonical_processing_bounds";
    // (case, rows, stage, its Event 3 code, processing reason)
    let cases = [
        // No regular file: out of scope before any read.
        (
            "missing",
            None,
            SourceScope,
            "canonical_source_scope_failed",
            "canonical_invalid_source",
        ),
        // More matches than one detector retains.
        (
            "detector",
            Some((0..2_000).map(user).collect::<Vec<_>>()),
            Evaluation,
            "canonical_evaluation_failed",
            bounds,
        ),
        // Few enough for the detector, too many for its detection event.
        (
            "detection",
            Some((0..500).map(user).collect()),
            Projection,
            "canonical_projection_failed",
            bounds,
        ),
        // More tool-name bytes than session activity retains.
        (
            "activity",
            Some((0..1_500).map(call).collect()),
            Activity,
            "canonical_activity_failed",
            bounds,
        ),
    ];
    let root = tempfile::tempdir().unwrap();
    for (case, rows, stage, code, reason) in cases {
        let path = root.path().join(format!("private-marker-{case}.jsonl"));
        if let Some(rows) = rows {
            let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
            std::fs::write(&path, text).unwrap();
        }
        let source = Source {
            client: ClientId::Claude,
            kind: SourceKind::Jsonl,
            source_id: "claude.projects".into(),
            path,
        };
        let scan = pipeline
            .scan_sources_detailed(&[source], &DetailedEvaluationOptions::default())
            .unwrap()
            .remove(0);
        let failure = scan
            .failure()
            .unwrap_or_else(|| panic!("{case}: source fails"));
        assert_eq!(failure.stage(), stage, "{case}");
        assert_eq!(failure.processing_code(), Some(reason), "{case}");
        assert_eq!(failure.acquisition_error(), None, "{case}");
        // Event 3 keeps the stage's code, without the reason.
        assert_eq!(failure.code(), code, "{case}");
        let [event] = scan.events.as_slice() else {
            panic!("{case}: {} events", scan.events.len())
        };
        assert_eq!(event.event_type, "scanner_error", "{case}");
        let error = event.evidence.iter().find(|item| item.field == "error");
        assert_eq!(
            error.map(|item| item.redacted_value.as_str()),
            Some(code),
            "{case}"
        );
        // Nothing of the source is returned, and there is no position to resume.
        assert!(scan.action_findings.is_empty() && scan.occurrences.is_empty());
        assert_eq!((scan.completion, scan.coverage()), (None, None), "{case}");
        assert!(scan.resume_token().is_none(), "{case}");
        let events = serde_json::to_string(&scan.events).unwrap();
        for diagnostic in [format!("{failure:?}"), events] {
            for private in ["private-marker", "needle", "TTTT"] {
                assert!(!diagnostic.contains(private), "{case}: {diagnostic}");
            }
        }
    }
}
