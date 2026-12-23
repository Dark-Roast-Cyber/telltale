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
        assert_eq!(page.quarantined_units(), 0, "{label}: quarantined");
        let call = tool_call(&page, &label);
        assert!(call.truncated(), "{label}: truncated");
        assert_eq!(call.text(), r#"{"path":null}"#, "{label}");
    }
}
