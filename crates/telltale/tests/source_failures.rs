//! A source that fails a processing stage names the stage and its closed
//! reason through the public pipeline, beside the unchanged Event 3
//! `scanner_error`. Neither carries the source's path or text.
use serde_json::{Value, json};
use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, Source, SourceFailureStage, SourceKind,
};

/// One rule matching user text.
const NEEDLE_RULE: &str = "title: Synthetic needle\nid: 00000000-0000-4000-8000-000000000001\nname: synthetic.needle\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|contains: needle\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n";

fn row(kind: &str, index: usize, message: Value) -> Value {
    json!({"type": kind, "uuid": format!("{kind}-{index}"), "sessionId": "synthetic-session",
        "timestamp": "2026-09-17T00:00:00Z", "message": message})
}

/// A matching message whose long word is costly to redact for its size.
fn user(index: usize) -> Value {
    let text = format!("needle {}", "word-".repeat(800));
    row("user", index, json!({"role": "user", "content": text}))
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

fn needle_pipeline() -> Pipeline {
    Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(NEEDLE_RULE)
        .build()
        .unwrap()
}

fn source(path: std::path::PathBuf, rows: &[Value]) -> Source {
    let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
    std::fs::write(&path, text).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

/// A few long hyphenated words cost redaction no more than other text.
#[test]
fn matching_messages_with_long_words_are_scored() {
    let root = tempfile::tempdir().unwrap();
    for count in [2, 12, 60] {
        let rows = (0..count).map(user).collect::<Vec<_>>();
        let source = [source(root.path().join(format!("{count}.jsonl")), &rows)];
        for pipeline in [
            needle_pipeline(),
            Pipeline::builder()
                .rules_document(NEEDLE_RULE)
                .build()
                .unwrap(),
        ] {
            let mut options = DetailedEvaluationOptions::default();
            options.process_chain = true;
            let detailed = pipeline.scan_sources_detailed(&source, &options).unwrap();
            let sessions = pipeline.scan_sessions(&source).unwrap();
            for scan in [&detailed[0], &sessions[0]] {
                assert_eq!(scan.failure(), None, "{count}");
                assert!(scan.omissions().is_empty(), "{count}");
                let detection = scan
                    .events
                    .iter()
                    .find(|event| event.event_type == "detection")
                    .expect("a detection");
                assert_eq!(detection.rule_ids, ["synthetic.needle"]);
                assert_eq!(detection.timeline_anchors.len(), count);
            }
            assert_eq!(detailed[0].action_findings.len(), count);
        }
    }
}

#[test]
fn each_failed_processing_stage_names_its_closed_reason() {
    use SourceFailureStage::{Activity, Evaluation, SourceScope};
    let pipeline = needle_pipeline();
    let bounds = "canonical_processing_bounds";
    // (case, rows, stage, its Event 3 code, processing reason)
    let cases = [
        // No regular file: out of scope before any read.
        (
            "missing",
            None::<Vec<Value>>,
            SourceScope,
            "canonical_source_scope_failed",
            "canonical_invalid_source",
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
            .scan_sources_detailed(
                std::slice::from_ref(&source),
                &DetailedEvaluationOptions::default(),
            )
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
        assert_eq!(failure.capacity_exceeded(), stage == Evaluation, "{case}");
        // These limits hold for the session projection too: the session-only
        // scan fails as well, rather than returning a partial session.
        let sessions = pipeline.scan_sessions(&[source]).unwrap().remove(0);
        assert!(sessions.failure().is_some(), "{case}");
        assert!(
            sessions
                .events
                .iter()
                .all(|event| event.event_type == "scanner_error"),
            "{case}"
        );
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
        assert!(scan.action_findings.is_empty());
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

/// Codex `shell` calls with a long hyphenated word, each matching the bundled
/// `execution.shell` rule.
fn shell_calls(count: usize) -> String {
    let command = format!("echo '{}'", "word-".repeat(800));
    let mut text = format!(
        "{}\n",
        json!({"type": "session_meta", "payload": {"id": "synthetic-shell"}})
    );
    for index in 0..count {
        let arguments = json!({"command": ["bash", "-lc", command]}).to_string();
        let call = json!({"type": "response_item", "payload": {"type": "function_call",
            "name": "shell", "call_id": format!("call-{index}"), "arguments": arguments}});
        text.push_str(&format!("{call}\n"));
    }
    text
}

#[test]
fn a_session_scan_reports_calls_with_long_words_without_actions() {
    let pipeline = Pipeline::builder()
        .without_community_rules()
        .build()
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("private-marker-shell.jsonl");
    std::fs::write(&path, shell_calls(12)).unwrap();
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path,
    };
    // Every call is an action whose excerpt is redacted; the session shows one.
    let detailed = pipeline
        .scan_sources_detailed(
            std::slice::from_ref(&source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    assert_eq!(detailed.failure(), None);
    assert_eq!(detailed.action_findings.len(), 12);

    let session = pipeline
        .scan_sessions(std::slice::from_ref(&source))
        .unwrap()
        .remove(0);
    assert!(session.failure().is_none());
    assert!(session.quarantined().is_empty() && session.bounded_units().is_empty());
    let detection = session
        .events
        .iter()
        .find(|event| event.event_type == "detection")
        .expect("session detection");
    assert!(detection.rule_ids.iter().any(|id| id == "execution.shell"));
    // Actions were not requested: none are returned, and no position is
    // offered that a later detailed scan could resume past.
    assert!(session.action_findings.is_empty());
    assert!(session.action_records_v2().is_empty());
    assert!(session.resume_token().is_none());

    // A failure that is not over capacity is not a fallback case.
    let missing = Source {
        path: root.path().join("private-marker-missing.jsonl"),
        ..source
    };
    let scan = pipeline
        .scan_sources_detailed(&[missing], &DetailedEvaluationOptions::default())
        .unwrap()
        .remove(0);
    assert!(!scan.failure().unwrap().capacity_exceeded());
}
