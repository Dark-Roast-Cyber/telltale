//! The text form of tool-call records, for every source that maps tool
//! calls. The sessions are those of [`cases`] with the arguments replaced by
//! [`reported`]; the SQLite stores assert the same form in their own modules.

use super::*;

/// Object arguments as a harness may write them: members out of order, extra
/// spaces, a line break in a value and a planted secret.
pub(super) fn reported() -> String {
    format!(
        r#"{{ "timeout": 2,  "command": "deploy with token {}\nsecond line", "flags": [true, null] }}"#,
        secret()
    )
}

/// [`reported`] as JSON: sorted keys, no extra spaces, redacted.
pub(super) const CANONICAL: &str = r#"{"command":"deploy with token [redacted-secret]\nsecond line","flags":[true,null],"timeout":2}"#;

/// [`reported`] as written, redacted, with each run of spaces as one.
const AS_WRITTEN: &str = r#"{ "timeout": 2, "command": "deploy with token [redacted-secret]\nsecond line", "flags": [true, null] }"#;

const PATCH: &str = "*** Begin Patch\n*** Add File: notes.md\n+synthetic\n*** End Patch";

/// A Copilot request whose text is no JSON.
const NOT_JSON: &str = "echo synthetic 'words";

/// The same with a line break, which the log holds as an escape.
const NOT_JSON_LINES: &str = "echo synthetic\necho 'words";

/// The arguments every object-valued case holds.
pub(super) const CASE_ARGUMENTS: &str = r#"{"command":"echo synthetic"}"#;

/// `text` as a JSON string literal, as Codex and Copilot logs store arguments.
fn encoded(text: &str) -> String {
    Value::from(text).to_string()
}

/// The case's session with its call's arguments replaced by [`reported`],
/// and the calls only that source holds appended.
fn body(case: &Case) -> String {
    let (from, to) = match case.client {
        ClientId::Codex => (encoded(CASE_ARGUMENTS), encoded(&reported())),
        ClientId::Copilot if case.source_id == "copilot.process_log" => (
            encoded(&format!(r#"{{"command":"deploy {}"}}"#, secret())),
            encoded(&reported()),
        ),
        _ => (CASE_ARGUMENTS.to_owned(), reported()),
    };
    assert!(case.body.contains(&from), "{}: arguments in body", case.id);
    let mut body = case.body.replace(&from, &to);
    match case.source_id {
        source_id if source_id.starts_with("codex.") => {
            body.push_str(&jsonl(&[
                json!({"type":"response_item","timestamp":"2026-11-20T10:00:05Z","payload":{"type":"custom_tool_call","name":"apply_patch","input":PATCH,"call_id":"call-2"}}),
            ]));
            body.push_str(concat!(
                r#"{"type":"response_item","timestamp":"2026-11-20T10:00:06Z","payload":{"type":"web_search_call","status":"completed","#,
                r#""action":{"type":"search","query":"synthetic query","queries":["first query","second query"]}}}"#,
                "\n"
            ));
        }
        "copilot.process_log" => {
            // The model's JSON can be spread over lines too.
            let spread = reported().replace(", ", ",\n");
            for arguments in [NOT_JSON, NOT_JSON_LINES, &spread] {
                let call = json!([{"type":"function_call","name":"bash","arguments":arguments}]);
                body.push_str(&format!(
                    "2026-11-20T10:00:02.000Z [INFO] Accumulated output items (1): {call}\n"
                ));
            }
        }
        _ => {}
    }
    body
}

/// The texts of the session's tool calls, in store order. Object arguments
/// are [`CANONICAL`] JSON unless the source is listed.
fn expected(source_id: &str) -> Vec<&'static str> {
    match source_id {
        // Codex reports function arguments as one string and a custom tool's
        // input as text; only a hosted search has an object.
        "codex.sessions" | "codex.archived_sessions" | "codex.headless_sessions" => vec![
            AS_WRITTEN,
            PATCH,
            r#"{"queries":["first query","second query"],"query":"synthetic query","type":"search"}"#,
        ],
        "copilot.process_log" => vec![CANONICAL, NOT_JSON, NOT_JSON_LINES, CANONICAL],
        _ => vec![CANONICAL],
    }
}

/// The page's tool calls hold exactly `expected`, whole and in order.
pub(super) fn check_calls(page: &SessionRecordPage, expected: &[&str], label: &str) {
    let calls: Vec<_> = page
        .records()
        .iter()
        .filter(|record| record.kind() == SessionRecordKind::ToolCall)
        .collect();
    assert_eq!(calls.len(), expected.len(), "{label}: tool calls");
    for (index, (call, expected)) in calls.iter().zip(expected).enumerate() {
        assert!(call.text() == *expected, "{label}: call {index}: text");
        assert!(!call.truncated(), "{label}: call {index}: truncated");
    }
}

#[test]
fn tool_call_text_form_is_fixed_for_every_file_source() {
    for case in cases() {
        let root = tempfile::tempdir().unwrap();
        let path = write(root.path(), case.relative, &body(&case));
        let source = source(case.client, case.source_id, case.kind, path);
        for (mode, options) in [
            ("bounded", transcript(None)),
            ("full", SessionRecordOptions::full_transcript()),
        ] {
            let label = format!("{} [{mode}]", case.id);
            let page =
                read(&source, &options).unwrap_or_else(|code| panic!("{label}: read: {code}"));
            check_calls(&page, &expected(case.source_id), &label);
        }
    }
}

/// A token on its own line of a multi-line argument directly follows the
/// escaped line break in the call's JSON text. One in colored or encoded text
/// follows another sequence that ends in a letter.
#[test]
fn a_token_after_an_escape_in_call_text_is_redacted() {
    let tail = "FAKEsynthetic0".repeat(3);
    // Each sequence as the argument holds it and as its JSON text does.
    let sequences = [
        ("\n", r"\n"),
        ("\u{1b}[32m", r"\u001b[32m"),
        (r"\033[0;1m", r"\\033[0;1m"),
        (r"\u{1b}[0m", r"\\u{1b}[0m"),
        ("\u{1b}(B", r"\u001b(B"),
        ("[1;38;5;12m", "[1;38;5;12m"),
        (r"\x0a", r"\\x0a"),
        ("%0A", "%0A"),
    ];
    for (prefix, (sequence, shown)) in ["gho_", "github_pat_", "npm_", "hf_", "sk-proj-"]
        .into_iter()
        .flat_map(|prefix| sequences.map(|sequence| (prefix, sequence)))
    {
        // Cut to a length every family accepts.
        let lines = format!("first line{sequence}{prefix}{}\nlast line", &tail[..36]);
        let masked = format!(r"first line{shown}[redacted-secret]\nlast line");
        let claude = jsonl(&[
            json!({"type":"assistant","sessionId":"synthetic-claude","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"Write","input":{"content":lines,"mode":"synthetic"}}]}}),
        ]);
        let codex = jsonl(&[
            json!({"type":"session_meta","timestamp":"2026-11-20T10:00:00Z","payload":{"id":"synthetic-codex","session_id":"synthetic-codex"}}),
            json!({"type":"response_item","timestamp":"2026-11-20T10:00:01Z","payload":{"type":"web_search_call","status":"completed","action":{"type":"search","query":lines}}}),
        ]);
        for (client, body, expected) in [
            (
                ClientId::Claude,
                claude,
                format!(r#"{{"content":"{masked}","mode":"synthetic"}}"#),
            ),
            (
                ClientId::Codex,
                codex,
                format!(r#"{{"query":"{masked}","type":"search"}}"#),
            ),
        ] {
            let case = cases()
                .into_iter()
                .find(|case| case.client == client)
                .unwrap();
            let root = tempfile::tempdir().unwrap();
            let path = write(root.path(), case.relative, &body);
            let source = source(case.client, case.source_id, case.kind, path);
            for (mode, options) in [
                ("bounded", transcript(None)),
                ("full", SessionRecordOptions::full_transcript()),
            ] {
                let label = format!("{} {prefix} after {shown} [{mode}]", case.id);
                let page =
                    read(&source, &options).unwrap_or_else(|code| panic!("{label}: read: {code}"));
                check_calls(&page, &[&expected], &label);
            }
        }
    }
}
