//! Tool arguments that hold authored text (a command, a patch, file content
//! or a prompt) past the structured string bound of 4 KiB, for the sources
//! whose tables declare them. Every store is synthetic.

use super::*;

const STRING_BOUND: usize = 4096;

/// Text of at least `bytes` with a planted secret over the old cut point,
/// another as its last bytes, and closing words before that one.
fn authored(bytes: usize) -> String {
    let token = secret();
    let mut text = String::from("echo ");
    while text.len() < STRING_BOUND - 2 * token.len() {
        text.push_str("synthetic words ");
    }
    text.push_str(&" ".repeat(STRING_BOUND - token.len() / 2 - text.len()));
    text.push_str(&token);
    while text.len() < bytes {
        text.push_str(" more synthetic text,\nwords,");
    }
    text.push_str(" closing synthetic words ");
    text.push_str(&token);
    text
}

/// The session of `client` with its one call replaced by `tool` called with
/// `arguments`, in the shape the harness stores that tool.
fn session(client: ClientId, tool: &str, arguments: &Value) -> (Case, String) {
    let case = cases()
        .into_iter()
        .find(|case| case.client == client)
        .unwrap();
    let mut lines: Vec<Value> = case
        .body
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    match client {
        ClientId::Codex => {
            lines[2]["payload"] = if arguments.is_string() {
                json!({"type":"custom_tool_call","name":tool,"input":arguments,"call_id":"call-1"})
            } else {
                json!({"type":"function_call","name":tool,"arguments":arguments.to_string(),"call_id":"call-1"})
            };
        }
        ClientId::Copilot => {
            let request = &mut lines[2]["data"]["toolRequests"][0];
            request["name"] = json!(tool);
            request["arguments"] = arguments.clone();
        }
        // A current Qwen record: the call is a part of the model's message.
        ClientId::Qwen => {
            lines[1] = json!({"uuid":"a1","parentUuid":null,"sessionId":case.session,"timestamp":"2026-11-20T10:00:02Z","type":"assistant","message":{"role":"model","parts":[
                {"text":"synthetic answer"},
                {"functionCall":{"id":"call-1","name":tool,"args":arguments}},
            ]}});
        }
        _ => {
            lines[1]["name"] = json!(tool);
            lines[1]["input"] = arguments.clone();
        }
    }
    let body = jsonl(&lines);
    (case, body)
}

/// Every source and tool whose arguments hold authored text, with the
/// arguments that carry `text`.
fn calls(text: &str) -> Vec<(ClientId, &'static str, Value)> {
    let argv = json!({"command": ["bash", "-lc", text], "workdir": "/synthetic"});
    let mut calls = vec![
        (ClientId::Codex, "shell", argv),
        (ClientId::Codex, "apply_patch", json!(text)),
        (ClientId::Codex, "exec", json!(text)),
        (ClientId::Copilot, "apply_patch", json!(text)),
        (ClientId::Copilot, "Edit", json!(text)),
    ];
    for (client, tool, key) in [
        (ClientId::Codex, "shell_command", "command"),
        (ClientId::Codex, "exec_command", "cmd"),
        (ClientId::Codex, "exec", "cmd"),
        (ClientId::Codex, "exec", "command"),
        (ClientId::Codex, "multi_tool_use.parallel", "cmd"),
        (ClientId::Codex, "apply_patch", "input"),
        (ClientId::Codex, "apply_patch", "command"),
        (ClientId::Codex, "apply_patch", "patch"),
        (ClientId::Codex, "write_stdin", "chars"),
        (ClientId::Codex, "spawn_agent", "message"),
        (ClientId::Codex, "send_input", "message"),
        (ClientId::Codex, "send_message", "message"),
        (ClientId::Codex, "followup_task", "message"),
        (ClientId::Copilot, "bash", "command"),
        (ClientId::Copilot, "create", "file_text"),
        (ClientId::Copilot, "edit", "new_str"),
        (ClientId::Copilot, "edit", "old_str"),
        (ClientId::Copilot, "task", "prompt"),
        (ClientId::OpenClaw, "exec", "command"),
        (ClientId::OpenClaw, "bash", "command"),
        (ClientId::OpenClaw, "bash", "cmd"),
        (ClientId::OpenClaw, "write", "content"),
        (ClientId::OpenClaw, "edit", "oldText"),
        (ClientId::OpenClaw, "edit", "newText"),
        (ClientId::OpenClaw, "apply_patch", "input"),
        (ClientId::Qwen, "run_shell_command", "command"),
        (ClientId::Qwen, "monitor", "command"),
        (ClientId::Qwen, "write_file", "content"),
        (ClientId::Qwen, "edit", "old_string"),
        (ClientId::Qwen, "edit", "new_string"),
        (ClientId::Qwen, "notebook_edit", "new_source"),
        (ClientId::Qwen, "agent", "prompt"),
        (ClientId::Qwen, "send_message", "message"),
        (ClientId::Qwen, "create_sub_session", "prompt"),
        (ClientId::Qwen, "workflow", "script"),
        (ClientId::Qwen, "exec", "source"),
    ] {
        calls.push((client, tool, json!({ key: text })));
    }
    calls
}

fn tool_call(page: &SessionRecordPage, label: &str) -> telltale_core::SessionRecord {
    let mut calls = page
        .records()
        .iter()
        .filter(|record| record.kind() == SessionRecordKind::ToolCall);
    let call = calls.next().unwrap_or_else(|| panic!("{label}: call"));
    assert!(calls.next().is_none(), "{label}: one call");
    call.clone()
}

/// A full transcript returns the argument whole; a bounded one cuts it at the
/// text bound. Neither shows a secret at the old cut point or at the end.
#[test]
fn long_authored_arguments_are_whole_and_redacted() {
    for bytes in [12_000, 40_000] {
        for (client, tool, arguments) in calls(&authored(bytes)) {
            let label = format!("{} {tool} {bytes}", client.as_str());
            let (case, body) = session(client, tool, &arguments);
            let root = tempfile::tempdir().unwrap();
            let path = write(root.path(), case.relative, &body);
            let source = source(case.client, case.source_id, case.kind, path);

            let page = read(&source, &SessionRecordOptions::full_transcript())
                .unwrap_or_else(|code| panic!("{label}: read: {code}"));
            assert_eq!(page.quarantined_units(), 0, "{label}: quarantined");
            let call = tool_call(&page, &label);
            assert!(!call.truncated(), "{label}: truncated");
            assert!(call.text().len() > bytes - 200, "{label}: length");
            assert!(
                call.text()
                    .contains("closing synthetic words [redacted-secret]"),
                "{label}: end of text"
            );
            assert_eq!(
                call.text().matches("[redacted-secret]").count(),
                2,
                "{label}: redactions"
            );

            let bounded = tool_call(&read(&source, &transcript(None)).unwrap(), &label);
            assert!(bounded.truncated(), "{label}: bounded");
            assert!(bounded.text().len() <= STRING_BOUND, "{label}: bound");
            assert_eq!(bounded.record_key(), call.record_key(), "{label}: key");
            for record in page.records().iter().chain([&bounded]) {
                assert!(!record.text().contains(SECRET_TAIL), "{label}: secret");
            }
        }
    }
}

/// How many records are listed when a value of one call was replaced. Qwen
/// writes a call inside a message, which such a value failed with its file.
fn lost(client: ClientId) -> usize {
    usize::from(client == ClientId::Qwen)
}

/// An argument that no source stores as authored text keeps the structured
/// bound: it is replaced, and the record says so.
#[test]
fn other_long_arguments_are_still_replaced_and_marked() {
    for (client, tool) in [
        (ClientId::Copilot, "view"),
        (ClientId::OpenClaw, "read"),
        (ClientId::Qwen, "read_file"),
    ] {
        let label = format!("{} {tool}", client.as_str());
        let (case, body) = session(client, tool, &json!({"path": authored(5_000)}));
        let root = tempfile::tempdir().unwrap();
        let path = write(root.path(), case.relative, &body);
        let source = source(case.client, case.source_id, case.kind, path);
        let page = read(&source, &SessionRecordOptions::full_transcript()).unwrap();
        assert_eq!(page.quarantined_units(), lost(client), "{label}: listed");
        let call = tool_call(&page, &label);
        assert!(call.truncated(), "{label}: truncated");
        assert_eq!(call.text(), r#"{"path":null}"#, "{label}");
    }
}

/// Reads one session and returns its page.
fn page_of(case: &Case, body: &str, label: &str) -> SessionRecordPage {
    let root = tempfile::tempdir().unwrap();
    let path = write(root.path(), case.relative, body);
    let source = source(case.client, case.source_id, case.kind, path);
    read(&source, &SessionRecordOptions::full_transcript())
        .unwrap_or_else(|code| panic!("{label}: read: {code}"))
}

/// Codex can store a call as a block of the message that made it. The
/// message's own text and the call are both kept, whatever the call holds.
#[test]
fn a_codex_message_keeps_its_text_beside_a_long_call() {
    let case = || {
        cases()
            .into_iter()
            .find(|case| case.client == ClientId::Codex)
            .unwrap()
    };
    let call = |id: &str, bytes: usize| {
        json!({"type":"tool_use","id":id,"name":"exec_command",
            "input":{"cmd": authored(bytes)}})
    };
    let text = json!({"type":"output_text","text":"synthetic words before"});
    let after = json!({"type":"output_text","text":"synthetic words after"});
    let result = json!({"type":"tool_result","tool_use_id":"c1",
        "content":{"output": "synthetic ".repeat(2_000)}});
    for (label, content, calls) in [
        ("one", json!([text, call("c1", 5_000)]), 1),
        ("between", json!([text, call("c1", 40_000), after]), 1),
        (
            "two",
            json!([text, call("c1", 9_000), call("c2", 9_000)]),
            2,
        ),
        ("result", json!([text, call("c1", 100), result]), 1),
    ] {
        let case = case();
        let body = jsonl(&[
            json!({"type":"session_meta","timestamp":"2026-11-20T10:00:00Z","payload":{"id":"s","session_id":"s"}}),
            json!({"type":"response_item","timestamp":"2026-11-20T10:00:01Z","payload":{"type":"message","role":"assistant","content":content}}),
        ]);
        let page = page_of(&case, &body, label);
        assert_eq!(page.quarantined_units(), 0, "{label}: quarantined");
        let of = |kind| {
            page.records()
                .iter()
                .filter(|record| record.kind() == kind)
                .collect::<Vec<_>>()
        };
        let [message] = of(SessionRecordKind::AssistantMessage)[..] else {
            panic!("{label}: one message")
        };
        assert!(message.text().contains("synthetic words before"), "{label}");
        let tools = of(SessionRecordKind::ToolCall);
        assert_eq!(tools.len(), calls, "{label}: calls");
        for tool in tools {
            assert!(!tool.truncated(), "{label}: truncated");
            assert!(
                tool.text()
                    .contains("closing synthetic words [redacted-secret]"),
                "{label}: end of call"
            );
        }
        for record in page.records() {
            assert!(!record.text().contains(SECRET_TAIL), "{label}: secret");
        }
    }
}

/// What else a call carries never costs it its command or its file text while
/// that text fits: other arguments are given up first.
#[test]
fn siblings_do_not_push_out_a_long_command() {
    let over = json!("other words ".repeat(420));
    let within = json!("other words ".repeat(330));
    for bytes in [50_000, 60_000] {
        for (client, tool, key) in [
            (ClientId::Copilot, "bash", "command"),
            (ClientId::OpenClaw, "exec", "command"),
            (ClientId::Qwen, "run_shell_command", "command"),
            (ClientId::Copilot, "create", "file_text"),
        ] {
            for (label, siblings) in [
                ("one over", json!({"note": over})),
                ("two over", json!({"note": over, "other": over})),
                (
                    "within",
                    json!({"a": within, "b": within, "c": within, "d": within}),
                ),
            ] {
                let label = format!("{} {tool} {bytes} {label}", client.as_str());
                let mut arguments = siblings;
                arguments[key] = json!(authored(bytes));
                arguments["path"] = json!("notes.txt");
                let (case, body) = session(client, tool, &arguments);
                let page = page_of(&case, &body, &label);
                assert_eq!(page.quarantined_units(), lost(client), "{label}: listed");
                let call = tool_call(&page, &label);
                assert!(
                    call.text()
                        .contains("closing synthetic words [redacted-secret]"),
                    "{label}: end of text"
                );
                assert!(call.text().contains("notes.txt"), "{label}: path");
                // Something was replaced, and the record says so.
                assert!(call.truncated(), "{label}: marked");
            }
        }
    }
}
