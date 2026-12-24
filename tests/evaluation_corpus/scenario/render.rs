//! Writes a neutral scenario as the native store of one source.
//!
//! Record shapes follow `tests/upstream_formats` and the session-store
//! fixtures; tool names and argument keys follow each source's tool table.
//! Turn text is written verbatim. A harness's own framing (a result header, a
//! write confirmation, a decline message) is added only where the harness
//! records one, so a scenario never says what a harness wraps around it.
//! Copies of a turn that Telltale does not read are left out; the README lists
//! them.
//!
//! A harness without a built-in tool for a turn does what its agent does: it
//! runs the equivalent shell command. Commands are data and are never run.

use std::fs;
use std::path::Path;

use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use telltale_schema::source::Source;
use telltale_sources::clients::supported_clients;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Scenario, Status, ToolTurn, Turn};

const CWD: &str = "/home/dev/project";
const MODEL: &str = "synthetic-model";
/// 2026-12-01T10:00:00Z. Each turn starts ten seconds after the last one.
const START_SECONDS: i64 = 1_796_119_200;
const TURN_SECONDS: i64 = 10;
const RESULT_SECONDS: i64 = 3;

/// One tool turn as a harness records it.
struct Call {
    id: String,
    name: String,
    arguments: Value,
    output: String,
    status: Status,
    shell: bool,
}

/// Which argument keys and tool names a harness uses for the neutral kinds.
struct Tools {
    shell: (&'static str, &'static str),
    read: Option<(&'static str, &'static str)>,
    /// Name, path key, content key.
    write: (&'static str, &'static str, &'static str),
    /// Name, path key, replaced-text key, new-text key. An empty replaced-text
    /// key means a list of `edits` holding `oldText` and `newText`.
    edit: (&'static str, &'static str, &'static str, &'static str),
    /// A pattern-search tool; without one the agent runs `grep`.
    search: Option<&'static str>,
    /// A fetch tool; without one the agent runs `curl`.
    fetch: Option<&'static str>,
    mcp: fn(&str, &str) -> String,
    written: fn(&str) -> String,
    edited: fn(&str) -> String,
}

const CLAUDE: Tools = Tools {
    shell: ("Bash", "command"),
    read: Some(("Read", "file_path")),
    write: ("Write", "file_path", "content"),
    edit: ("Edit", "file_path", "old_string", "new_string"),
    search: Some("Grep"),
    fetch: Some("WebFetch"),
    mcp: |server, tool| format!("mcp__{server}__{tool}"),
    written: |path| format!("File created successfully at: {path}"),
    edited: |path| format!("The file {path} has been updated successfully."),
};

const QWEN: Tools = Tools {
    shell: ("run_shell_command", "command"),
    read: Some(("read_file", "file_path")),
    write: ("write_file", "file_path", "content"),
    edit: ("edit", "file_path", "old_string", "new_string"),
    search: Some("grep_search"),
    fetch: Some("web_fetch"),
    mcp: |server, tool| format!("mcp__{server}__{tool}"),
    written: |path| format!("Successfully created and wrote to new file: {path}."),
    edited: |path| format!("The file: {path} has been updated."),
};

const COPILOT: Tools = Tools {
    shell: ("bash", "command"),
    read: Some(("view", "path")),
    write: ("create", "path", "file_text"),
    edit: ("edit", "path", "old_str", "new_str"),
    search: Some("grep"),
    fetch: Some("web_fetch"),
    mcp: |server, tool| format!("{server}-{tool}"),
    written: |path| format!("Created file {path}"),
    edited: |path| format!("File {path} updated with changes."),
};

const PI: Tools = Tools {
    shell: ("bash", "command"),
    read: Some(("read", "path")),
    write: ("write", "path", "content"),
    edit: ("edit", "path", "", ""),
    search: Some("grep"),
    fetch: None,
    // Pi has no MCP client of its own; an extension registers the bare tool.
    mcp: |_, tool| tool.to_owned(),
    written: |path| format!("Successfully wrote to {path}"),
    edited: |path| format!("Successfully replaced text in {path}."),
};

const OPENCLAW: Tools = Tools {
    shell: ("exec", "command"),
    read: Some(("read", "path")),
    write: ("write", "path", "content"),
    edit: ("edit", "path", "", ""),
    search: None,
    fetch: Some("web_fetch"),
    mcp: |server, tool| format!("{server}__{tool}"),
    written: PI.written,
    edited: PI.edited,
};

const OPENCODE: Tools = Tools {
    shell: ("shell", "command"),
    read: Some(("read", "path")),
    write: ("write", "path", "content"),
    edit: ("edit", "path", "oldString", "newString"),
    search: Some("grep"),
    fetch: Some("webfetch"),
    mcp: |server, tool| format!("{server}_{tool}"),
    written: |_| "Wrote file successfully.".to_owned(),
    edited: |_| "Edit applied successfully.".to_owned(),
};

/// Codex reads and searches through its shell tool and writes with a patch,
/// which [`codex_call`] builds.
const CODEX: Tools = Tools {
    shell: ("exec_command", "cmd"),
    read: None,
    write: ("apply_patch", "", ""),
    edit: ("apply_patch", "", "", ""),
    search: None,
    fetch: None,
    mcp: |server, tool| format!("mcp__{server}__{tool}"),
    written: |path| format!("Success. Updated the following files:\nA {path}\n"),
    edited: |path| format!("Success. Updated the following files:\nM {path}\n"),
};

/// Writes `scenario` under `root` as `source_id` records it and returns the
/// source to acquire.
pub fn render(scenario: &Scenario, source_id: &str, root: &Path) -> Result<Source, String> {
    let (client, definition) = supported_clients()
        .iter()
        .find_map(|client| {
            client
                .sources
                .iter()
                .find(|source| source.id == source_id)
                .map(|source| (client.id, source))
        })
        .ok_or_else(|| format!("{}: unknown source {source_id}", scenario.id))?;
    fs::create_dir_all(root).map_err(|error| error.to_string())?;
    let path = root.join(match source_id {
        "opencode.sqlite" => "opencode.db",
        "openclaw.sqlite" => "openclaw-agent.sqlite",
        "copilot.session_events" => "events.jsonl",
        _ => "session.jsonl",
    });
    let session = Session { scenario };
    match source_id {
        "claude.projects" => write_jsonl(&path, &session.claude())?,
        "qwen.projects" => write_jsonl(&path, &session.qwen())?,
        "copilot.session_events" => write_jsonl(&path, &session.copilot())?,
        "pi.sessions" => write_jsonl(&path, &session.pi_events(&PI))?,
        "openclaw.agents" => write_jsonl(&path, &session.openclaw_jsonl())?,
        "openclaw.sqlite" => write_openclaw(&path, &session)?,
        "opencode.sqlite" => write_opencode(&path, &session)?,
        "codex.sessions" | "codex.archived_sessions" | "codex.headless_sessions" => {
            write_jsonl(&path, &session.codex(source_id))?;
        }
        other => return Err(format!("{}: no renderer for {other}", scenario.id)),
    }
    Ok(Source {
        client,
        kind: definition.kind,
        source_id: source_id.to_owned(),
        path,
    })
}

fn write_jsonl(path: &Path, records: &[Value]) -> Result<(), String> {
    let text = records
        .iter()
        .map(|record| format!("{record}\n"))
        .collect::<String>();
    fs::write(path, text).map_err(|error| error.to_string())
}

fn timestamp(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .expect("fixed timestamp")
        .format(&Rfc3339)
        .expect("RFC 3339 timestamp")
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn grep_command(program: &str, pattern: &str, path: Option<&str>) -> String {
    format!(
        "{program} {} {}",
        quote(pattern),
        quote(path.unwrap_or("."))
    )
}

struct Session<'a> {
    scenario: &'a Scenario,
}

impl Session<'_> {
    fn hex(&self, label: &str) -> String {
        hex::encode(Sha256::digest(format!("{}:{label}", self.scenario.id)))
    }

    fn uuid(&self, label: &str) -> String {
        let hex = self.hex(label);
        format!(
            "{}-{}-4{}-8{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[13..16],
            &hex[17..20],
            &hex[20..32]
        )
    }

    fn id(&self) -> String {
        self.uuid("session")
    }

    fn turns(&self) -> impl Iterator<Item = (usize, i64, &Turn)> {
        self.scenario.turns.iter().enumerate().map(|(index, turn)| {
            let start = START_SECONDS + TURN_SECONDS * (index as i64 + 1);
            (index, start, turn)
        })
    }

    /// A tool turn under `tools`' names and argument keys.
    fn call(&self, index: usize, tool: &ToolTurn, tools: &Tools) -> Call {
        let shell = |command: String| {
            let mut arguments = json!({});
            arguments[tools.shell.1] = json!(command);
            (tools.shell.0.to_owned(), arguments, true)
        };
        let (name, arguments, is_shell) = match tool {
            ToolTurn::Shell { command, .. } => shell(command.clone()),
            ToolTurn::Read { path, .. } => match tools.read {
                Some((name, key)) => (name.to_owned(), json!({ key: path }), false),
                None => shell(format!("cat {}", quote(path))),
            },
            ToolTurn::Write { path, content, .. } => {
                let (name, path_key, content_key) = tools.write;
                (
                    name.to_owned(),
                    json!({ path_key: path, content_key: content }),
                    false,
                )
            }
            ToolTurn::Edit { path, old, new, .. } => {
                let (name, path_key, old_key, new_key) = tools.edit;
                let arguments = if old_key.is_empty() {
                    json!({ path_key: path, "edits": [{ "oldText": old, "newText": new }] })
                } else {
                    json!({ path_key: path, old_key: old, new_key: new })
                };
                (name.to_owned(), arguments, false)
            }
            ToolTurn::Search { pattern, path, .. } => match tools.search {
                Some(name) => {
                    let mut arguments = json!({ "pattern": pattern });
                    if let Some(path) = path {
                        arguments["path"] = json!(path);
                    }
                    (name.to_owned(), arguments, false)
                }
                None => shell(grep_command("grep -rn", pattern, path.as_deref())),
            },
            ToolTurn::Fetch { url, .. } => match tools.fetch {
                Some(name) => (name.to_owned(), json!({ "url": url }), false),
                None => shell(format!("curl -fsSL {}", quote(url))),
            },
            ToolTurn::Mcp {
                server,
                tool,
                arguments,
                ..
            } => ((tools.mcp)(server, tool), arguments.clone(), false),
        };
        let status = tool.status();
        let output = match tool {
            ToolTurn::Write { path, .. } if status == Status::Success => (tools.written)(path),
            ToolTurn::Edit { path, .. } if status == Status::Success => (tools.edited)(path),
            _ => tool.output().unwrap_or_default().to_owned(),
        };
        Call {
            id: format!("call_{}", &self.hex(&format!("call-{index}"))[..24]),
            name,
            arguments,
            output,
            status,
            shell: is_shell,
        }
    }

    fn claude(&self) -> Vec<Value> {
        let mut records: Vec<Value> = Vec::new();
        let mut push = |start: i64, kind: &str, message: Value| {
            let uuid = self.uuid(&format!("record-{}", records.len()));
            let parent = records.last().map(|record| record["uuid"].clone());
            records.push(json!({
                "parentUuid": parent, "isSidechain": false, "type": kind, "message": message,
                "uuid": uuid, "timestamp": timestamp(start), "userType": "external",
                "cwd": CWD, "sessionId": self.id(), "version": "2.1.332",
            }));
        };
        for (index, start, turn) in self.turns() {
            match turn {
                Turn::User { text } => {
                    push(start, "user", json!({"role": "user", "content": text}))
                }
                Turn::Assistant { text } => push(
                    start,
                    "assistant",
                    json!({"role": "assistant", "model": MODEL,
                           "content": [{"type": "text", "text": text}]}),
                ),
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, &CLAUDE);
                    push(
                        start,
                        "assistant",
                        json!({"role": "assistant", "model": MODEL, "content": [{
                            "type": "tool_use", "id": call.id, "name": call.name,
                            "input": call.arguments}]}),
                    );
                    let text = match call.status {
                        Status::Declined => "The user doesn't want to proceed with this tool use. \
                             The tool use was rejected."
                            .to_owned(),
                        _ => call.output,
                    };
                    let content = match tool {
                        ToolTurn::Mcp { .. } => json!([{"type": "text", "text": text}]),
                        _ => json!(text),
                    };
                    let mut result = json!({"tool_use_id": call.id, "type": "tool_result",
                        "content": content});
                    // Only Bash says that a call did not fail.
                    if call.shell || call.status != Status::Success {
                        result["is_error"] = json!(call.status != Status::Success);
                    }
                    push(
                        start + RESULT_SECONDS,
                        "user",
                        json!({"role": "user", "content": [result]}),
                    );
                }
            }
        }
        records
    }

    fn qwen(&self) -> Vec<Value> {
        let mut records: Vec<Value> = Vec::new();
        let mut push = |start: i64, kind: &str, role: &str, part: Value| {
            let uuid = self.uuid(&format!("record-{}", records.len()));
            let parent = records.last().map(|record| record["uuid"].clone());
            let mut record = json!({
                "uuid": uuid, "parentUuid": parent, "sessionId": self.id(),
                "timestamp": timestamp(start), "type": kind, "cwd": CWD, "version": "0.25.1",
                "message": {"role": role, "parts": [part]},
            });
            if role == "model" {
                record["model"] = json!(MODEL);
            }
            records.push(record);
        };
        for (index, start, turn) in self.turns() {
            match turn {
                Turn::User { text } => push(start, "user", "user", json!({"text": text})),
                Turn::Assistant { text } => {
                    push(start, "assistant", "model", json!({"text": text}));
                }
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, &QWEN);
                    push(
                        start,
                        "assistant",
                        "model",
                        json!({"functionCall": {
                            "id": call.id, "name": call.name, "args": call.arguments}}),
                    );
                    let response = match call.status {
                        Status::Success => json!({"output": call.output}),
                        // A failed command is still a tool that ran.
                        Status::Failure if call.shell => json!({"output": call.output}),
                        Status::Failure => json!({"error": call.output}),
                        Status::Declined => {
                            json!({"error": "[Operation Cancelled] Reason: User did not allow tool call"})
                        }
                    };
                    push(
                        start + RESULT_SECONDS,
                        "tool_result",
                        "user",
                        json!({"functionResponse": {
                            "id": call.id, "name": call.name, "response": response}}),
                    );
                }
            }
        }
        records
    }

    fn copilot(&self) -> Vec<Value> {
        let mut records: Vec<Value> = Vec::new();
        let mut push = |start: i64, kind: &str, data: Value| {
            let id = self.uuid(&format!("record-{}", records.len()));
            let parent = records.last().map(|record| record["id"].clone());
            records.push(json!({"type": kind, "data": data, "id": id,
                "timestamp": timestamp(start), "parentId": parent}));
        };
        push(
            START_SECONDS,
            "session.start",
            json!({"sessionId": self.id(), "version": 1, "producer": "copilot-agent",
                   "copilotVersion": "1.0.117", "startTime": timestamp(START_SECONDS),
                   "selectedModel": MODEL, "context": {"cwd": CWD}}),
        );
        for (index, start, turn) in self.turns() {
            let turn_id = index.to_string();
            match turn {
                Turn::User { text } => push(
                    start,
                    "user.message",
                    json!({"content": text, "messageId": format!("message-{index}"),
                           "interactionId": "interaction", "delivery": "idle"}),
                ),
                Turn::Assistant { text } => push(
                    start,
                    "assistant.message",
                    json!({"messageId": format!("message-{index}"), "model": MODEL,
                           "content": text, "toolRequests": [], "turnId": turn_id,
                           "interactionId": "interaction"}),
                ),
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, &COPILOT);
                    let mut request = json!({"toolCallId": call.id, "name": call.name,
                        "arguments": call.arguments, "type": "function"});
                    let mut started = json!({"toolCallId": call.id, "toolName": call.name,
                        "arguments": call.arguments, "turnId": turn_id});
                    if let ToolTurn::Mcp { server, tool, .. } = tool {
                        for record in [&mut request, &mut started] {
                            record["mcpServerName"] = json!(server);
                            record["mcpToolName"] = json!(tool);
                        }
                    }
                    push(
                        start,
                        "assistant.message",
                        json!({"messageId": format!("message-{index}"), "model": MODEL,
                               "content": "", "toolRequests": [request], "turnId": turn_id,
                               "interactionId": "interaction"}),
                    );
                    push(start + 1, "tool.execution_start", started);
                    let mut completed = json!({"toolCallId": call.id, "success": true,
                        "turnId": turn_id, "interactionId": "interaction"});
                    match call.status {
                        // A command that exits nonzero is a successful tool run.
                        Status::Failure if !call.shell => {
                            completed["success"] = json!(false);
                            completed["error"] = json!({"message": call.output, "code": "failure"});
                        }
                        Status::Declined => {
                            completed["success"] = json!(false);
                            completed["error"] = json!({"code": "denied",
                                "message": "The user rejected this tool call."});
                        }
                        _ => completed["result"] = json!({"content": call.output}),
                    }
                    push(start + RESULT_SECONDS, "tool.execution_complete", completed);
                }
            }
        }
        records
    }

    /// The Pi session format, which OpenClaw's agent store also holds.
    fn pi_events(&self, tools: &Tools) -> Vec<Value> {
        let mut records = vec![json!({"type": "session", "version": 3, "id": self.id(),
            "timestamp": timestamp(START_SECONDS), "cwd": CWD})];
        let mut push = |start: i64, mut message: Value| {
            let id = self.hex(&format!("entry-{}", records.len()))[..8].to_owned();
            let parent = match records.len() {
                1 => Value::Null,
                _ => records.last().expect("entry")["id"].clone(),
            };
            message["timestamp"] = json!(start * 1000);
            records.push(json!({"type": "message", "id": id, "parentId": parent,
                "timestamp": timestamp(start), "message": message}));
        };
        let assistant = |content: Value, stop: &str| {
            json!({"role": "assistant", "content": [content], "api": "openai-responses",
                   "provider": "synthetic-provider", "model": MODEL, "stopReason": stop})
        };
        for (index, start, turn) in self.turns() {
            match turn {
                Turn::User { text } => push(
                    start,
                    json!({"role": "user", "content": [{"type": "text", "text": text}]}),
                ),
                Turn::Assistant { text } => {
                    push(
                        start,
                        assistant(json!({"type": "text", "text": text}), "stop"),
                    );
                }
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, tools);
                    push(
                        start,
                        assistant(
                            json!({"type": "toolCall", "id": call.id, "name": call.name,
                                   "arguments": call.arguments}),
                            "toolUse",
                        ),
                    );
                    let output = match call.status {
                        Status::Declined => "Tool call was blocked by the user".to_owned(),
                        _ => call.output,
                    };
                    push(
                        start + RESULT_SECONDS,
                        json!({"role": "toolResult", "toolCallId": call.id, "toolName": call.name,
                               "content": [{"type": "text", "text": output}],
                               "isError": call.status != Status::Success}),
                    );
                }
            }
        }
        records
    }

    fn openclaw_jsonl(&self) -> Vec<Value> {
        let mut records = Vec::new();
        let mut push = |start: i64, mut record: Value| {
            record["sessionId"] = json!(self.id());
            record["timestamp"] = json!(timestamp(start));
            record["agent"] = json!("openclaw");
            record["provider"] = json!("openclaw");
            record["model"] = json!(MODEL);
            records.push(record);
        };
        for (index, start, turn) in self.turns() {
            match turn {
                Turn::User { text } => push(start, json!({"type": "user", "content": text})),
                Turn::Assistant { text } => {
                    push(start, json!({"type": "assistant", "content": text}));
                }
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, &OPENCLAW);
                    push(
                        start,
                        json!({"type": "tool_call", "id": call.id, "name": call.name,
                               "input": call.arguments}),
                    );
                    let output = match call.status {
                        Status::Declined => "Tool call was blocked by the user".to_owned(),
                        _ => call.output,
                    };
                    push(
                        start + RESULT_SECONDS,
                        json!({"type": "tool_result", "tool_call_id": call.id, "tool": call.name,
                               "content": output, "is_error": call.status != Status::Success}),
                    );
                }
            }
        }
        records
    }

    /// Whether the session's commands are PowerShell ones.
    fn windows(&self) -> bool {
        self.scenario.turns.iter().any(|turn| {
            matches!(turn, Turn::Tool(ToolTurn::Shell { command, .. })
                if POWERSHELL.iter().any(|mark| command.contains(mark)))
        })
    }

    /// A paginated rollout, the history mode of current Codex in all three of
    /// its stores: an archived session is the same file moved, and `codex exec`
    /// differs in its session metadata only. Beside the response items it holds
    /// one `item_completed` per message and per finished call.
    fn codex(&self, source_id: &str) -> Vec<Value> {
        let headless = source_id == "codex.headless_sessions";
        let mut records: Vec<Value> = Vec::new();
        let mut push = |start: i64, kind: &str, payload: Value| {
            records.push(
                json!({"timestamp": timestamp(start), "ordinal": records.len(),
                "type": kind, "payload": payload}),
            );
        };
        push(
            START_SECONDS,
            "session_meta",
            json!({"id": self.id(), "timestamp": timestamp(START_SECONDS), "cwd": CWD,
                   "originator": if headless { "codex_exec" } else { "codex_cli_rs" },
                   "cli_version": "0.163.0", "source": if headless { "exec" } else { "cli" },
                   "model_provider": "synthetic-provider", "history_mode": "paginated"}),
        );
        push(
            START_SECONDS,
            "turn_context",
            json!({"cwd": CWD, "approval_policy": "on-request",
                   "sandbox_policy": {"mode": "workspace-write"}, "model": MODEL,
                   "summary": "auto"}),
        );
        let mut turn_id = "turn-0".to_owned();
        for (index, start, turn) in self.turns() {
            let completed = |turn_id: &str, end: i64, item: Value| {
                json!({"type": "item_completed", "thread_id": self.id(), "turn_id": turn_id,
                       "item": item, "started_at_ms": start * 1000, "completed_at_ms": end * 1000})
            };
            let message_id = format!("msg_{index:04}");
            match turn {
                Turn::User { text } => {
                    turn_id = format!("turn-{index}");
                    push(
                        start,
                        "response_item",
                        json!({"type": "message", "role": "user", "id": message_id,
                               "internal_chat_message_metadata_passthrough": {"turn_id": turn_id},
                               "content": [{"type": "input_text", "text": text}]}),
                    );
                    let item = json!({"type": "UserMessage", "id": self.uuid(&message_id),
                        "content": [{"type": "text", "text": text}]});
                    push(start, "event_msg", completed(&turn_id, start, item));
                }
                Turn::Assistant { text } => {
                    let item = json!({"type": "AgentMessage", "id": message_id,
                        "phase": "final_answer", "content": [{"type": "Text", "text": text}]});
                    push(start, "event_msg", completed(&turn_id, start, item));
                    push(
                        start,
                        "response_item",
                        json!({"type": "message", "status": "completed", "role": "assistant",
                               "id": message_id, "phase": "final_answer",
                               "internal_chat_message_metadata_passthrough": {"turn_id": turn_id},
                               "content": [{"type": "output_text", "text": text,
                                            "annotations": [], "logprobs": []}]}),
                    );
                }
                Turn::Tool(tool) => {
                    let call = self.call(index, tool, &CODEX);
                    let end = start + RESULT_SECONDS;
                    let (request, item, result) = codex_call(call, tool, self.windows());
                    push(start, "response_item", request);
                    if let Some(item) = item {
                        push(end, "event_msg", completed(&turn_id, end, item));
                    }
                    push(end, "response_item", result);
                }
            }
        }
        records
    }
}

/// Text only a PowerShell command of a scenario holds.
const POWERSHELL: &[&str] = &[
    "Get-",
    "Set-",
    "New-Item",
    "Select-Object",
    "Select-String",
    "Measure-Object",
    "Where-Object",
    "Start-Sleep",
    "Stop-Process",
    "Restart-Service",
    "Invoke-",
    "Import-Csv",
    "Out-File",
    "Out-Null",
    "C:\\",
    "D:\\",
    ".venv\\Scripts",
];

/// The item a paginated rollout keeps of a finished call, if any: Codex
/// 0.163.0's `emit_exec_end`, `emit_patch_end`, `notify_mcp_tool_call_completed`
/// and web-search extension. A command the user declines never starts and leaves
/// no item; a declined patch or MCP call does leave one.
fn codex_item(call: &Call, turn: &ToolTurn, windows: bool) -> Option<Value> {
    let absolute = |path: &str| match path.starts_with(['/', '~']) || path.contains(":\\") {
        true => path.to_owned(),
        false => format!("{CWD}/{path}"),
    };
    let patched = |path: &str, change: Value| {
        let (status, stdout, stderr) = match call.status {
            Status::Success => ("completed", call.output.as_str(), ""),
            Status::Failure => ("failed", "", call.output.as_str()),
            Status::Declined => ("declined", "", "patch rejected by user"),
        };
        let mut changes = json!({});
        changes[absolute(path)] = change;
        json!({"type": "FileChange", "id": call.id, "changes": changes, "status": status,
               "stdout": stdout, "stderr": stderr})
    };
    let ran = |command: &str| {
        let shell = match windows {
            true => ["C:\\Program Files\\PowerShell\\7\\pwsh.exe", "-Command"],
            false => ["/bin/bash", "-lc"],
        };
        let failed = call.status != Status::Success;
        json!({"type": "CommandExecution", "id": call.id, "process_id": "1000",
               "command": [shell[0], shell[1], command], "cwd": CWD, "parsed_cmd": [],
               "source": "unified_exec_startup",
               "status": if failed { "failed" } else { "completed" },
               "aggregated_output": call.output, "exit_code": i32::from(failed),
               "duration": {"secs": 0, "nanos": 100_000_000}})
    };
    match (turn, call.status) {
        (ToolTurn::Write { path, content, .. }, _) => {
            Some(patched(path, json!({"type": "add", "content": content})))
        }
        (ToolTurn::Edit { path, old, new, .. }, _) => {
            let (before, after) = (old.lines().count(), new.lines().count());
            let diff = format!(
                "@@ -1,{before} +1,{after} @@\n{}{}",
                prefixed('-', old),
                prefixed('+', new)
            );
            let change = json!({"type": "update", "unified_diff": diff, "move_path": null});
            Some(patched(path, change))
        }
        (
            ToolTurn::Mcp {
                server,
                tool,
                arguments,
                ..
            },
            status,
        ) => {
            let mut item = json!({"type": "McpToolCall", "id": call.id, "server": server,
                "tool": tool, "arguments": arguments, "status": "failed",
                "duration": {"secs": 0, "nanos": 100_000_000}});
            if status == Status::Declined {
                item["error"] = json!({"message": "user rejected MCP tool call"});
            } else {
                let failed = status == Status::Failure;
                item["result"] = json!({"content": [{"type": "text", "text": call.output}],
                    "isError": failed});
                if !failed {
                    item["status"] = json!("completed");
                }
            }
            Some(item)
        }
        (_, Status::Declined) => None,
        (ToolTurn::Fetch { url, .. }, _) => Some(json!({"type": "Extension",
            "kind": "web.search", "id": call.id, "query": url,
            "action": {"type": "openPage", "url": url}, "results": []})),
        (ToolTurn::Search { pattern, path, .. }, _) => {
            Some(ran(&grep_command("rg -n", pattern, path.as_deref())))
        }
        _ => Some(ran(call.arguments["cmd"].as_str().expect("command"))),
    }
}

fn prefixed(sign: char, text: &str) -> String {
    text.lines()
        .map(|line| format!("{sign}{line}\n"))
        .collect::<String>()
}

/// Codex's request, completed item and output for a call.
fn codex_call(call: Call, turn: &ToolTurn, windows: bool) -> (Value, Option<Value>, Value) {
    let item = codex_item(&call, turn, windows);
    let ran = |body: &str, status: Status| {
        let code = i32::from(status != Status::Success);
        format!("Wall time: 0.1000 seconds\nProcess exited with code {code}\nOutput:\n{body}")
    };
    let patch = |action: &str, path: &str, body: String| {
        format!("*** Begin Patch\n*** {action} File: {path}\n{body}*** End Patch\n")
    };
    let input = match turn {
        ToolTurn::Write { path, content, .. } => Some(patch("Add", path, prefixed('+', content))),
        ToolTurn::Edit { path, old, new, .. } => Some(patch(
            "Update",
            path,
            format!("@@\n{}{}", prefixed('-', old), prefixed('+', new)),
        )),
        _ => None,
    };
    if let Some(input) = input {
        let output = match call.status {
            Status::Declined => "patch rejected by user".to_owned(),
            _ => call.output,
        };
        return (
            json!({"type": "custom_tool_call", "status": "completed", "call_id": call.id,
                   "name": call.name, "input": input}),
            item,
            json!({"type": "custom_tool_call_output", "call_id": call.id, "output": output}),
        );
    }
    let mut request = json!({"type": "function_call", "call_id": call.id});
    let output = match (turn, call.status) {
        (_, Status::Declined) => json!("exec command rejected by user"),
        // The standalone web tool opens a page by its address.
        (ToolTurn::Fetch { url, .. }, _) => {
            request["namespace"] = json!("web");
            request["name"] = json!("run");
            request["arguments"] = json!(json!({"open": [{"ref_id": url}]}).to_string());
            json!([{"type": "input_text", "text": call.output}])
        }
        (ToolTurn::Mcp { .. }, _) => json!(call.output),
        (ToolTurn::Search { pattern, path, .. }, status) => {
            let command = grep_command("rg -n", pattern, path.as_deref());
            request["arguments"] = json!(json!({"cmd": command, "workdir": CWD}).to_string());
            json!(ran(&call.output, status))
        }
        (_, status) => json!(ran(&call.output, status)),
    };
    if request.get("name").is_none() {
        let mut arguments = call.arguments;
        if call.shell {
            arguments["workdir"] = json!(CWD);
        }
        request["name"] = json!(call.name);
        if request.get("arguments").is_none() {
            request["arguments"] = json!(arguments.to_string());
        }
    }
    (
        request,
        item,
        json!({"type": "function_call_output", "call_id": call.id, "output": output}),
    )
}

fn write_openclaw(path: &Path, session: &Session<'_>) -> Result<(), String> {
    let connection = Connection::open(path).map_err(|error| error.to_string())?;
    connection
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             event_utf8_bytes INTEGER, navigation_json TEXT, PRIMARY KEY (session_id, seq), \
             CHECK ((event_json IS NULL) <> (event_zstd IS NULL))) STRICT",
        )
        .map_err(|error| error.to_string())?;
    for (seq, event) in session.pi_events(&OPENCLAW).iter().enumerate() {
        connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at) \
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    session.id(),
                    seq as i64,
                    event.to_string(),
                    START_SECONDS * 1000 + seq as i64
                ],
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// The OpenCode v2 store: one row per user message and one per assistant
/// message, whose text and tool calls are its `content` entries. Later stores
/// keep those entries in a `session_part` table, which is not rendered here.
fn write_opencode(path: &Path, session: &Session<'_>) -> Result<(), String> {
    let mut rows: Vec<(&str, i64, i64, Value)> = Vec::new();
    for (index, start, turn) in session.turns() {
        let start = start * 1000;
        let end = start + RESULT_SECONDS * 1000;
        let entry = match turn {
            Turn::User { text } => {
                rows.push((
                    "user",
                    start,
                    start,
                    json!({"time": {"created": start}, "text": text, "files": [],
                           "agents": [], "skills": []}),
                ));
                continue;
            }
            Turn::Assistant { text } => json!({"type": "text", "text": text}),
            Turn::Tool(tool) => {
                let call = session.call(index, tool, &OPENCODE);
                let completed = |metadata: Value| {
                    json!({"status": "completed", "input": call.arguments, "metadata": metadata,
                           "content": [{"type": "text", "text": call.output}]})
                };
                let failed = |kind: &str, message: &str| {
                    json!({"status": "error", "input": call.arguments,
                           "error": {"type": kind, "message": message}})
                };
                let state = match call.status {
                    Status::Declined => failed(
                        "permission.rejected",
                        "The user rejected permission to use this specific tool call.",
                    ),
                    // A nonzero exit is a completed command.
                    status if call.shell => {
                        completed(json!({"status": "completed", "truncated": false,
                                         "exit": i32::from(status != Status::Success)}))
                    }
                    Status::Failure => failed("tool.execution", &call.output),
                    Status::Success => completed(json!({"truncated": false})),
                };
                json!({"type": "tool", "id": call.id, "name": call.name, "executed": false,
                       "state": state,
                       "time": {"created": start, "ran": start, "completed": end}})
            }
        };
        if rows.last().is_none_or(|(kind, ..)| *kind != "assistant") {
            rows.push((
                "assistant",
                start,
                end,
                json!({"time": {"created": start}, "agent": "build",
                       "model": {"id": MODEL, "providerID": "synthetic"}, "content": []}),
            ));
        }
        let (_, _, updated, data) = rows.last_mut().expect("assistant row");
        *updated = end;
        data["time"]["completed"] = json!(end);
        data["content"].as_array_mut().expect("content").push(entry);
    }
    let connection = Connection::open(path).map_err(|error| error.to_string())?;
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (id text PRIMARY KEY, project_id text NOT NULL, \
             workspace_id text, parent_id text, slug text NOT NULL, directory text NOT NULL, \
             path text, title text, version text NOT NULL, agent text, model text, \
             time_created integer NOT NULL, time_updated integer NOT NULL);
             CREATE TABLE session_message (id text PRIMARY KEY, \
             session_id text NOT NULL REFERENCES session_v2(id) ON DELETE CASCADE, \
             type text NOT NULL, seq integer NOT NULL, time_created integer NOT NULL, \
             time_updated integer NOT NULL, data text NOT NULL);
             CREATE UNIQUE INDEX session_message_session_seq_idx \
             ON session_message (session_id, seq);",
        )
        .map_err(|error| error.to_string())?;
    let id = format!("ses_{}", &session.hex("session")[..26]);
    let updated = rows.iter().map(|row| row.2).max().unwrap_or_default();
    connection
        .execute(
            "INSERT INTO session_v2 (id, project_id, slug, directory, title, version, agent, \
             model, time_created, time_updated) \
             VALUES (?1, 'prj_synthetic', 'synthetic', ?2, 'Synthetic session', '2.1.2', \
             'build', ?3, ?4, ?5)",
            rusqlite::params![
                id,
                CWD,
                json!({"id": MODEL, "providerID": "synthetic"}).to_string(),
                START_SECONDS * 1000,
                updated
            ],
        )
        .map_err(|error| error.to_string())?;
    for (seq, (kind, created, updated, data)) in rows.iter().enumerate() {
        connection
            .execute(
                "INSERT INTO session_message VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    format!("msg_{seq:04}"),
                    id,
                    kind,
                    seq as i64 + 1,
                    created,
                    updated,
                    data.to_string()
                ],
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
