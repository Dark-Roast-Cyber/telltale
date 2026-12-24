//! Full transcripts: `SessionRecordOptions::full_transcript()` and
//! `SessionRecordText::Full`. Every store is synthetic.

use super::*;
use telltale_core::{SessionRecord, SessionRecordText};

fn full(root: Option<&Path>) -> SessionRecordOptions {
    let mut value = SessionRecordOptions::full_transcript();
    value.root = root.map(Into::into);
    value
}

/// The case's body with its secret-bearing prompt replaced by [`long_text`].
fn long_body(case: &Case) -> String {
    let prompt = format!("deploy with token {}", secret());
    assert!(case.body.contains(&prompt), "{}: prompt in body", case.id);
    case.body.replace(&prompt, &long_text(case.id))
}

fn long_record<'a>(page: &'a SessionRecordPage, label: &str) -> &'a SessionRecord {
    page.records()
        .iter()
        .find(|record| record.text().contains("word 0,"))
        .unwrap_or_else(|| panic!("{label}: long record"))
}

#[test]
fn every_identity_returns_whole_redacted_text() {
    for case in cases() {
        let root = tempfile::tempdir().unwrap();
        let path = write(root.path(), case.relative, &long_body(&case));
        let source = source(case.client, case.source_id, case.kind, path);
        for (mode, root) in [("root", Some(root.path())), ("no_root", None)] {
            let label = format!("{} [{mode}]", case.id);
            let page =
                read(&source, &full(root)).unwrap_or_else(|code| panic!("{label}: read: {code}"));
            assert_eq!(kinds(&page), case.expected, "{label}: kinds");
            assert!(!page.has_more(), "{label}: has_more");
            let record = long_record(&page, &label);
            assert!(!record.truncated(), "{label}: truncated");
            assert!(record.text().len() > 8 * 4096, "{label}: whole length");
            assert!(
                record.text().contains("closing synthetic words"),
                "{label}: end of text"
            );
            assert!(
                record.text().contains("[redacted-secret]"),
                "{label}: redaction marker"
            );
            for record in page.records() {
                assert!(!record.text().contains(SECRET_TAIL), "{label}: secret");
                assert!(
                    !record.text().contains(RESULT_MARKER),
                    "{label}: result body"
                );
            }

            // The bounded form of the same records cuts the long one and
            // keys every record alike, so a cursor serves both modes.
            let bounded = read(&source, &transcript(root)).unwrap();
            assert!(
                long_record(&bounded, &label).truncated(),
                "{label}: bounded cut"
            );
            let keys = |page: &SessionRecordPage| {
                page.records()
                    .iter()
                    .map(|record| (record.ordinal(), record.record_key().to_owned()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(keys(&bounded), keys(&page), "{label}: keys");
        }
    }
}

#[test]
fn crlf_sources_and_text_read_like_lf() {
    for case in cases() {
        // A line break inside the prompt, as the store escapes it.
        let body = long_body(&case).replace("word 1,", "word 1,\\r\\nnext line");
        let crlf = body.replace('\n', "\r\n");
        let root = tempfile::tempdir().unwrap();
        let lf_path = write(root.path(), &format!("lf/{}", case.relative), &body);
        let crlf_path = write(root.path(), &format!("crlf/{}", case.relative), &crlf);
        let lf = read(
            &source(case.client, case.source_id, case.kind, lf_path),
            &full(None),
        )
        .unwrap_or_else(|code| panic!("{}: lf read: {code}", case.id));
        let page = read(
            &source(case.client, case.source_id, case.kind, crlf_path),
            &full(None),
        )
        .unwrap_or_else(|code| panic!("{}: crlf read: {code}", case.id));
        assert_eq!(page, lf, "{}: CRLF store differs", case.id);
        assert!(!page.records().is_empty(), "{}: records", case.id);
        let record = long_record(&page, case.id);
        assert!(
            !record.text().contains('\r'),
            "{}: carriage return",
            case.id
        );
        assert!(
            record.text().contains("word 1,\nnext line"),
            "{}: line break kept",
            case.id
        );
    }
}

/// A Claude session with a tool result, command output filed as a user
/// record, and a long command output.
fn claude_with_output() -> String {
    let output = format!("{} end of output", "synthetic output line\n".repeat(600));
    jsonl(&[
        json!({"type":"user","sessionId":"synthetic-claude","uuid":"u1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":"list the files"}}),
        json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"listing"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls"}}]}}),
        json!({"type":"user","sessionId":"synthetic-claude","uuid":"r1","timestamp":"2026-11-20T10:00:03Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":RESULT_MARKER}]}}),
        json!({"type":"user","sessionId":"synthetic-claude","uuid":"o1","timestamp":"2026-11-20T10:00:04Z","message":{"role":"user","content":format!("<bash-stdout>{RESULT_MARKER}\n{output}</bash-stdout>")}}),
        json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a2","timestamp":"2026-11-20T10:00:05Z","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}),
    ])
}

#[test]
fn content_switches_select_records_and_command_output_is_a_tool_result() {
    use SessionRecordKind::{AssistantMessage, ToolCall, ToolResult, UserMessage};
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/output.jsonl",
        &claude_with_output(),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);

    let default = read(&source, &full(None)).unwrap();
    assert_eq!(
        kinds(&default),
        [UserMessage, AssistantMessage, ToolCall, AssistantMessage]
    );
    assert!(
        default
            .records()
            .iter()
            .all(|r| !r.text().contains(RESULT_MARKER)),
        "output in a default record"
    );

    let mut no_prompts = full(None);
    no_prompts.content.user_messages = false;
    assert_eq!(
        kinds(&read(&source, &no_prompts).unwrap()),
        [AssistantMessage, ToolCall, AssistantMessage]
    );

    let mut results = full(None);
    results.content.tool_results = true;
    let page = read(&source, &results).unwrap();
    assert_eq!(
        kinds(&page),
        [
            UserMessage,
            AssistantMessage,
            ToolCall,
            ToolResult,
            ToolResult,
            AssistantMessage
        ]
    );
    let output = &page.records()[4];
    assert!(!output.truncated(), "command output truncated");
    assert!(output.text().contains(RESULT_MARKER));
    assert!(output.text().len() > 8 * 1024, "command output whole");
    assert!(output.text().ends_with("end of output</bash-stdout>"));
}

#[test]
fn messages_without_text_are_not_records() {
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/blank.jsonl",
        &jsonl(&[
            json!({"type":"user","sessionId":"synthetic-claude","uuid":"u1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":" \n\t "}}),
            json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"  \n "},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls"}}]}}),
        ]),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);
    for options in [full(None), transcript(None)] {
        let page = read(&source, &options).unwrap();
        assert_eq!(kinds(&page), [SessionRecordKind::ToolCall]);
    }
}

fn numbered_session(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({"type":"user","sessionId":"synthetic-resume","uuid":format!("u{index}"),
                "timestamp":format!("2026-11-20T10:00:{index:02}Z"),
                "message":{"role":"user","content":format!("prompt {index} {}", long_text("resume"))}})
        })
        .collect()
}

fn after(options: &SessionRecordOptions, page: &SessionRecordPage) -> SessionRecordOptions {
    let mut value = options.clone();
    value.after_ordinal = page.next_after_ordinal();
    value.after_record_key = page.next_after_record_key().map(str::to_owned);
    value
}

#[test]
fn cursors_resume_full_transcripts_and_report_changed_stores() {
    let root = tempfile::tempdir().unwrap();
    let mut lines = numbered_session(4);
    let path = write(
        root.path(),
        ".claude/projects/synthetic/resume.jsonl",
        &jsonl(&lines),
    );
    let source = source(
        ClientId::Claude,
        "claude.projects",
        SourceKind::Jsonl,
        path.clone(),
    );
    let whole = read(&source, &full(None)).unwrap();
    assert_eq!(whole.records().len(), 4);

    // One record per page, resumed by cursor, gives the same records.
    let mut paged = full(None);
    paged.max_records = 1;
    let mut records = Vec::new();
    let mut options = paged.clone();
    loop {
        let page = read(&source, &options).unwrap();
        records.extend(page.records().iter().cloned());
        if !page.has_more() {
            break;
        }
        options = after(&paged, &page);
    }
    assert_eq!(records, whole.records());

    // A cursor taken from a bounded read resumes a full one.
    let mut bounded = transcript(None);
    bounded.max_records = 2;
    let first = read(&source, &bounded).unwrap();
    let rest = read(&source, &after(&full(None), &first)).unwrap();
    assert_eq!(rest.records(), &whole.records()[2..]);

    // An append is read after the cursor, without the records before it.
    let cursor = after(&full(None), &whole);
    lines.push(json!({"type":"user","sessionId":"synthetic-resume","uuid":"u4","timestamp":"2026-11-20T10:01:00Z","message":{"role":"user","content":"appended prompt"}}));
    fs::write(&path, jsonl(&lines)).unwrap();
    let appended = read(&source, &cursor).unwrap();
    let texts: Vec<&str> = appended.records().iter().map(|r| r.text()).collect();
    assert_eq!(texts, ["appended prompt"]);

    // A rewritten cursor record, or a store cut before it, fails closed.
    let resumed = after(&full(None), &appended);
    lines[4]["message"]["content"] = json!("rewritten prompt");
    fs::write(&path, jsonl(&lines)).unwrap();
    assert_eq!(
        read(&source, &resumed).err(),
        Some(SESSION_RECORD_CURSOR_CHANGED)
    );
    fs::write(&path, jsonl(&lines[..2])).unwrap();
    assert_eq!(
        read(&source, &resumed).err(),
        Some(SESSION_RECORD_CURSOR_CHANGED)
    );
}

#[test]
fn a_record_larger_than_the_page_budget_is_returned_alone_and_whole() {
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/budget.jsonl",
        &jsonl(&numbered_session(3)),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);
    let mut small = full(None);
    small.max_record_bytes = 64;
    small.max_total_bytes = 64;
    let mut seen = Vec::new();
    let mut options = small.clone();
    loop {
        let page = read(&source, &options).unwrap();
        assert_eq!(page.records().len(), 1, "one record per page");
        let record = &page.records()[0];
        assert!(!record.truncated() && record.text().len() > 16 * 1024);
        assert_eq!(page.total_bytes(), record.text().len());
        seen.push(record.ordinal());
        if !page.has_more() {
            break;
        }
        options = after(&small, &page);
    }
    assert_eq!(seen, [0, 1, 2]);
}

#[test]
fn values_the_source_read_left_out_mark_the_record_truncated() {
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/bounded.jsonl",
        &jsonl(&[
            json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[
                {"type":"tool_use","id":"toolu_1","name":"SyntheticTool","input":{"note":"kept","payload":"x".repeat(200_000)}}]}}),
            json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a2","timestamp":"2026-11-20T10:00:03Z","message":{"role":"assistant","content":[
                {"type":"tool_use","id":"toolu_2","name":"SyntheticTool","input":{"note":"kept"}}]}}),
        ]),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);
    for options in [full(None), transcript(None)] {
        let page = read(&source, &options).unwrap();
        let flags: Vec<bool> = page.records().iter().map(|r| r.truncated()).collect();
        assert_eq!(flags, [true, false], "{:?}", options.text);
        assert!(!page.records()[0].text().contains(&"x".repeat(64)));
    }
    assert_eq!(full(None).text, SessionRecordText::Full);
}

/// A tool argument longer than the source read keeps for that client is
/// replaced before redaction; the record says so rather than looking whole.
#[test]
fn long_commands_are_whole_for_every_identity() {
    for case in cases() {
        let (from, to) = ("echo synthetic".to_owned(), long_text(case.id));
        let root = tempfile::tempdir().unwrap();
        let path = write(root.path(), case.relative, &case.body.replace(&from, &to));
        let page = read(
            &source(case.client, case.source_id, case.kind, path),
            &full(None),
        )
        .unwrap_or_else(|code| panic!("{}: read: {code}", case.id));
        let call = page
            .records()
            .iter()
            .find(|r| r.kind() == SessionRecordKind::ToolCall)
            .unwrap_or_else(|| panic!("{}: tool call", case.id));
        assert!(
            call.text().contains("closing synthetic words"),
            "{}: command cut",
            case.id
        );
        assert!(!call.truncated(), "{}: truncated", case.id);
        assert!(!call.text().contains(SECRET_TAIL), "{}: secret", case.id);
    }
}

/// A message of a few hundred KiB, such as a pasted log, is returned whole. A
/// secret across the former 64 KiB bound and one at the end are redacted.
#[test]
fn a_long_message_is_returned_whole_for_every_identity() {
    const FORMER_BOUND: usize = 65_536;
    let line = "synthetic log line, all well.\n";
    let token = secret();
    let lines = |count: usize| line.repeat(count);
    let mut text = lines(FORMER_BOUND / line.len() - 1);
    text.push_str(&" ".repeat(FORMER_BOUND - token.len() / 2 - text.len()));
    text.push_str(&token);
    text.push('\n');
    text.push_str(&lines(4_000));
    text.push_str("closing synthetic words ");
    text.push_str(&token);
    let encoded = Value::from(text.as_str()).to_string();
    for case in cases() {
        let prompt = Value::from(format!("deploy with token {token}")).to_string();
        assert!(case.body.contains(&prompt), "{}: prompt in body", case.id);
        let root = tempfile::tempdir().unwrap();
        let path = write(
            root.path(),
            case.relative,
            &case.body.replace(&prompt, &encoded),
        );
        let source = source(case.client, case.source_id, case.kind, path);
        let page = read(&source, &full(None)).unwrap_or_else(|code| panic!("{}: {code}", case.id));
        assert_eq!(kinds(&page), case.expected, "{}: kinds", case.id);
        assert_eq!(page.quarantined_units(), 0, "{}: quarantined", case.id);
        let record = page
            .records()
            .iter()
            .find(|record| record.kind() == SessionRecordKind::UserMessage)
            .unwrap();
        assert!(!record.truncated(), "{}: truncated", case.id);
        assert_eq!(
            record.text().matches("all well.").count(),
            text.matches("all well.").count(),
            "{}: lines",
            case.id
        );
        assert!(
            record
                .text()
                .ends_with("closing synthetic words [redacted-secret]"),
            "{}: end",
            case.id
        );
        assert_eq!(
            record.text().matches("[redacted-secret]").count(),
            2,
            "{}: redactions",
            case.id
        );
        assert!(!record.text().contains(SECRET_TAIL), "{}: secret", case.id);
    }
}

/// A message longer than the source read keeps (256 KiB of text) is left out
/// of the read and counted, never returned cut.
#[test]
fn an_oversized_message_leaves_every_other_record() {
    let huge = Value::from("synthetic words ".repeat(17_000)).to_string();
    for case in cases() {
        let prompt = Value::from(format!("deploy with token {}", secret())).to_string();
        let root = tempfile::tempdir().unwrap();
        let path = write(
            root.path(),
            case.relative,
            &case.body.replace(&prompt, &huge),
        );
        let source = source(case.client, case.source_id, case.kind, path);
        let page = read(&source, &full(None)).unwrap_or_else(|code| panic!("{}: {code}", case.id));
        assert_eq!(page.quarantined_units(), 1, "{}", case.id);
        // The prompt is each case's first record.
        assert_eq!(kinds(&page), case.expected[1..], "{}", case.id);
    }
}

#[test]
fn messages_over_the_source_read_bound_are_counted_not_returned() {
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/huge.jsonl",
        &jsonl(&[
            json!({"type":"user","sessionId":"synthetic-claude","uuid":"u1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":"synthetic words ".repeat(17_000)}}),
            json!({"type":"user","sessionId":"synthetic-claude","uuid":"u2","timestamp":"2026-11-20T10:00:02Z","message":{"role":"user","content":"after the long prompt"}}),
        ]),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);
    let page = read(&source, &full(None)).unwrap();
    let texts: Vec<&str> = page.records().iter().map(|r| r.text()).collect();
    assert_eq!(texts, ["after the long prompt"]);
    assert_eq!(page.quarantined_units(), 1);
}
