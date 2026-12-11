//! External embedding-consumer tests for `Pipeline::read_session_records`.

use std::fs;

use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, SessionRecordContent, SessionRecordKind,
    SessionRecordOptions, SessionRecordText, Source, SourceKind,
};

#[test]
fn external_consumer_reads_redacted_records_with_cursor_resume() {
    let dir = tempfile::tempdir().unwrap();
    let projects = dir.path().join(".claude/projects/synthetic");
    fs::create_dir_all(&projects).unwrap();
    let path = projects.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            r#"{"type":"user","sessionId":"embed-sess","uuid":"u1","timestamp":"2026-11-20T10:00:00Z","message":{"role":"user","content":"Check token ghp_Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO"}}"#,
            "\n",
            r#"{"type":"user","sessionId":"embed-sess","uuid":"u2","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":"<bash-stdout>HIDDEN_BY_DEFAULT</bash-stdout>"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"embed-sess","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"All set."}]}}"#,
            "\n",
        ),
    )
    .unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".to_owned(),
        kind: SourceKind::Jsonl,
        path,
    };

    let pipeline = Pipeline::builder().build().unwrap();
    let page1 = pipeline
        .read_session_records(&source, &{
            let mut value = SessionRecordOptions::default();
            value.max_records = 1;
            value.content = SessionRecordContent::transcript_without_results();
            value.root = Some(dir.path().to_path_buf());
            value
        })
        .unwrap();
    assert_eq!(page1.records().len(), 1);
    assert!(page1.has_more());
    assert_eq!(page1.records()[0].kind(), SessionRecordKind::UserMessage);
    assert_eq!(page1.records()[0].text(), "Check token [redacted-secret]");

    let page2 = pipeline
        .read_session_records(&source, &{
            let mut value = SessionRecordOptions::default();
            value.after_ordinal = page1.next_after_ordinal();
            value.after_record_key = page1.next_after_record_key().map(str::to_owned);
            value.content = SessionRecordContent::transcript_without_results();
            value.root = Some(dir.path().to_path_buf());
            value
        })
        .unwrap();
    assert_eq!(page2.records().len(), 1);
    assert_eq!(
        page2.records()[0].kind(),
        SessionRecordKind::AssistantMessage
    );
    assert!(!page2.records()[0].text().contains("HIDDEN_BY_DEFAULT"));
    assert!(!page2.has_more());
}

#[test]
fn external_consumer_reads_a_full_transcript() {
    let dir = tempfile::tempdir().unwrap();
    let projects = dir.path().join(".claude/projects/synthetic");
    fs::create_dir_all(&projects).unwrap();
    let path = projects.join("session.jsonl");
    let prompt = format!(
        "{} then token ghp_Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO and the end",
        "a long synthetic prompt line\n".repeat(400)
    );
    let line = serde_json::json!({"type":"user","sessionId":"embed-sess","uuid":"u1","timestamp":"2026-11-20T10:00:00Z","message":{"role":"user","content":prompt}});
    fs::write(&path, format!("{line}\n")).unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".to_owned(),
        kind: SourceKind::Jsonl,
        path,
    };

    let mut options = SessionRecordOptions::full_transcript();
    options.root = Some(dir.path().to_path_buf());
    assert_eq!(options.text, SessionRecordText::Full);
    let page = Pipeline::builder()
        .build()
        .unwrap()
        .read_session_records(&source, &options)
        .unwrap();
    let record = &page.records()[0];
    assert!(!record.truncated());
    assert!(record.text().len() > 8 * 1024);
    assert!(record.text().ends_with("[redacted-secret] and the end"));
}

#[test]
fn external_consumer_joins_actions_to_their_tool_call_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.jsonl");
    let call = |id: &str, command: &str| {
        serde_json::json!({"type":"assistant","sessionId":"embed-sess","uuid":id,
            "timestamp":"2026-11-20T10:00:00Z","message":{"role":"assistant","content":[
                {"type":"tool_use","id":id,"name":"Bash","input":{"command":command}}]}})
    };
    // Two equal calls, and two whose arguments are too long for both to get a key.
    let long = format!("echo needle {}", "word ".repeat(8_000));
    let rows = [
        call("c1", "echo needle"),
        call("c2", "echo needle"),
        call("c3", &long),
        call("c4", &long),
    ];
    fs::write(&path, rows.map(|row| format!("{row}\n")).concat()).unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".to_owned(),
        kind: SourceKind::Jsonl,
        path,
    };
    let pipeline = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(
            "title: Synthetic test\nid: 67c36ba2-d168-44a2-8728-d37afc7d975c\n\
             name: synthetic.link.command\ntaxonomy: telltale\nlogsource:\n    \
             product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        \
             tool.command|contains: needle\n    condition: selection\nlevel: low\ntelltale:\n    \
             category: synthetic\n    score: 1\n    explanation: Synthetic test.\n",
        )
        .build()
        .unwrap();
    let page = pipeline
        .read_session_records(&source, &SessionRecordOptions::full_transcript())
        .unwrap();
    let scan = pipeline
        .scan_sources_detailed(&[source], &DetailedEvaluationOptions::default())
        .unwrap()
        .remove(0);
    let mut joined = scan
        .action_findings
        .iter()
        .map(|action| {
            let link = action.session_record_link().expect("linked");
            let record = page
                .records()
                .iter()
                .position(|record| {
                    record.ordinal() == link.ordinal()
                        && record.kind() == SessionRecordKind::ToolCall
                        && link
                            .record_key()
                            .is_none_or(|key| key == record.record_key())
                })
                .expect("the call's record");
            // Without a key, a store rewritten since the scan goes unnoticed.
            (record, link.record_key().is_some())
        })
        .collect::<Vec<_>>();
    joined.sort_unstable();
    assert_eq!(
        joined,
        [(0, true), (1, true), (2, true), (3, false)],
        "every call is placed, the last by its ordinal alone"
    );
}
