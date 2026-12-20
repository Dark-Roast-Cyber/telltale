//! External embedding-consumer tests for `Pipeline::read_session_records`.

use std::fs;

use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, PipelineError, SESSION_RECORD_CURSOR_CHANGED,
    SessionRecord, SessionRecordContent, SessionRecordKind, SessionRecordOptions,
    SessionRecordText, Source, SourceKind,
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

/// The collection loop of `docs/embedding.md` (full transcripts): the cursor
/// advances only after `ship` accepts a page, including the final one, and an
/// empty page without more keeps it.
fn collect(
    pipeline: &Pipeline,
    source: &Source,
    options: &mut SessionRecordOptions,
    mut ship: impl FnMut(&[SessionRecord]) -> Result<(), &'static str>,
) -> Result<(), String> {
    loop {
        let page =
            pipeline
                .read_session_records(source, options)
                .map_err(|error| match &error {
                    PipelineError::SessionRecords(error) => error.code().to_owned(),
                    other => other.to_string(),
                })?;
        ship(page.records())?;
        if let Some(ordinal) = page.next_after_ordinal() {
            options.after_ordinal = Some(ordinal);
            options.after_record_key = page.next_after_record_key().map(str::to_owned);
        }
        if !page.has_more() {
            return Ok(());
        }
    }
}

#[test]
fn external_consumer_hands_off_a_full_transcript_and_resumes_after_the_final_page() {
    let dir = tempfile::tempdir().unwrap();
    let projects = dir.path().join(".claude/projects/synthetic");
    fs::create_dir_all(&projects).unwrap();
    let path = projects.join("handoff.jsonl");
    let prompt = format!(
        "{}token ghp_Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO\nlast prompt line",
        "a long synthetic prompt line\n".repeat(400)
    );
    let output = format!("{}end of output", "synthetic output line\n".repeat(400));
    let row = |value: serde_json::Value| format!("{value}\n");
    let mut body = [
        row(
            serde_json::json!({"type":"user","sessionId":"handoff","uuid":"u1","timestamp":"2026-11-20T10:00:00Z","message":{"role":"user","content":prompt}}),
        ),
        row(
            serde_json::json!({"type":"assistant","sessionId":"handoff","uuid":"a1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"assistant","content":[{"type":"text","text":"listing\nthe files"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls -la\npwd"}}]}}),
        ),
        row(
            serde_json::json!({"type":"user","sessionId":"handoff","uuid":"r1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":output}]}}),
        ),
        row(
            serde_json::json!({"type":"assistant","sessionId":"handoff","uuid":"a2","timestamp":"2026-11-20T10:00:03Z","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}),
        ),
    ]
    .concat();
    fs::write(&path, &body).unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".to_owned(),
        kind: SourceKind::Jsonl,
        path: path.clone(),
    };
    let pipeline = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(
            "title: Synthetic test\nid: 5b0f9b8e-6f0c-4a51-9d2e-3c1a7e4f2b19\n\
             name: synthetic.never.matches\ntaxonomy: telltale\nlogsource:\n    \
             product: ai_agent\n    category: tool_activity\ndetection:\n    selection:\n        \
             tool.command|contains: synthetic-absent-needle\n    condition: selection\nlevel: low\n\
             telltale:\n    category: synthetic\n    score: 1\n    explanation: Synthetic test.\n",
        )
        .build()
        .unwrap();

    // Collection does not depend on detection: this session has no findings.
    let scan = pipeline
        .scan_sources_detailed(
            std::slice::from_ref(&source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap()
        .remove(0);
    assert!(scan.failure().is_none(), "the scan succeeded");
    assert!(scan.action_findings.is_empty());
    assert!(scan.action_records_v2().is_empty());

    let mut options = SessionRecordOptions::full_transcript();
    options.root = Some(dir.path().to_path_buf());
    options.content.tool_results = true;
    options.max_records = 2;

    // A refused handoff leaves the cursor, so the next read replays the page.
    let mut shipped: Vec<SessionRecord> = Vec::new();
    let mut refused: Vec<SessionRecord> = Vec::new();
    let error = collect(&pipeline, &source, &mut options, |records| {
        if shipped.is_empty() {
            shipped.extend_from_slice(records);
            Ok(())
        } else {
            refused.extend_from_slice(records);
            Err("downstream refused")
        }
    })
    .unwrap_err();
    assert_eq!(error, "downstream refused");
    assert_eq!(shipped.len(), 2);
    collect(&pipeline, &source, &mut options, |records| {
        shipped.extend_from_slice(records);
        Ok(())
    })
    .unwrap();
    assert_eq!(shipped[2..4], refused[..], "the refused page is replayed");

    use SessionRecordKind::{AssistantMessage, ToolCall, ToolResult, UserMessage};
    let kinds: Vec<_> = shipped.iter().map(SessionRecord::kind).collect();
    assert_eq!(
        kinds,
        [
            UserMessage,
            AssistantMessage,
            ToolCall,
            ToolResult,
            AssistantMessage
        ]
    );
    assert!(shipped.iter().all(|record| !record.truncated()));
    let text = |index: usize| shipped[index].text();
    assert!(text(0).len() > 8 * 1024);
    assert!(text(0).ends_with("token [redacted-secret]\nlast prompt line"));
    assert!(!text(0).contains("ghp_"));
    assert_eq!(text(1), "listing\nthe files");
    assert_eq!(shipped[2].tool_name(), Some("Bash"));
    assert_eq!(text(2), r#"{"command":"ls -la\npwd"}"#);
    assert!(text(3).len() > 8 * 1024 && text(3).ends_with("end of output"));
    assert_eq!(options.after_ordinal, Some(shipped[4].ordinal()));

    // Polling from the final page's cursor returns nothing and keeps it.
    let cursor = (options.after_ordinal, options.after_record_key.clone());
    collect(&pipeline, &source, &mut options, |records| {
        assert!(records.is_empty(), "the final page is not replayed");
        Ok(())
    })
    .unwrap();
    assert_eq!(
        (options.after_ordinal, options.after_record_key.clone()),
        cursor
    );

    // An append is read after the cursor, without the records before it.
    body.push_str(&row(
        serde_json::json!({"type":"user","sessionId":"handoff","uuid":"u2","timestamp":"2026-11-20T10:01:00Z","message":{"role":"user","content":"appended\nprompt"}}),
    ));
    fs::write(&path, &body).unwrap();
    let mut appended = Vec::new();
    collect(&pipeline, &source, &mut options, |records| {
        appended.extend(records.iter().map(|record| record.text().to_owned()));
        Ok(())
    })
    .unwrap();
    assert_eq!(appended, ["appended\nprompt"]);

    // A store rewritten at the cursor fails closed; the caller starts over.
    fs::write(&path, body.replace("appended\\nprompt", "rewritten")).unwrap();
    assert_eq!(
        collect(&pipeline, &source, &mut options, |_| Ok(())).unwrap_err(),
        SESSION_RECORD_CURSOR_CHANGED
    );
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
