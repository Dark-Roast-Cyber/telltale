# Agent Capability Profiles

This document records what each supported source can expose from its raw store.
Detection and analyst review must not assume every source has the same visibility.

Legend: **Full** is reliably present and extracted, **Partial** is conditional,
**Absent** is not present, and **Lossy** exists upstream but canonical mapping
does not preserve it as a structured fact.

## Supported sources

### Codex

Sources: `codex.sessions`, `codex.archived_sessions`,
`codex.headless_sessions` (JSONL).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | Role and event-message records are parsed. |
| Tool calls and results | Full | Tool names, arguments, and result content are parsed. |
| Model, provider, agent | Full | Inherited from session metadata when needed. |
| Workspace | Partial | Present in some session metadata. |
| Timestamp and session ID | Full | Source-reported values only. A missing session id fails closed. |
| Process ID and exit code | Partial | Process ID is absent. A completed command preserves `exit_code` as `tool.exit_code`. |
| Call ID, error state, content parts | Partial | Preserved when the source reports them. Missing IDs are not fabricated. A text-only message with more than 64 parts keeps its text as one part, joined by newlines in order. |
| Completed file changes | Partial | Exact `item_completed` / `FileChange` maps to one reported Tool result: structured add/delete content, update diff/move path, optional terminal status and diagnostic fields. Field-labeled result text is searchable; no filesystem execution or file state is inferred. Existing structured and search bounds apply. |
| Completed standalone web searches | Partial | Exact `item_completed` / `Extension` of kind `web.search`. When the model's own `web.run` call with the same `call_id` appears earlier in the rollout, it is checked and counted but not projected: that call is the request and its own output, when present, is the result. With no such earlier call (a search made by a code-mode script) it is the only record and maps to one reported Tool result named `web_search` with no matching request: the closed action as arguments and the returned results as structured content with a parsed searchable view. No status, success or network request is inferred (an item whose `results` is absent or null has status `unknown`; an empty `results` array reports no status), and result content is never taken as a request. Other `Extension` kinds are quarantined. Existing structured and search bounds apply. |

The Canonical Observation v2 adapter covers all three
registered Codex identities. It does not use filename/path fallback for v2
identity.

### Claude Code

Source: `claude.projects` (JSONL).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | Mixed `message.content` blocks are parsed. |
| Tool calls and results | Full | `tool_use` and `tool_result` blocks are parsed. |
| Model | Full | Preserved from source records. |
| Provider and agent | Partial | Not always source-reported. |
| Workspace | Absent | Not available in this source contract. |
| Timestamp | Partial | Not guaranteed on every entry. |
| Session ID | Full | Source-reported value only. A missing session id is replay unverifiable. |
| Process ID and exit code | Absent | Not reported. |
| Call ID, error state, content parts | Partial | Preserved when the source reports them. Missing IDs are not fabricated. |

### OpenClaw

Sources: `openclaw.agents` (existing JSONL fixtures, including archived/reset
suffixes) and `openclaw.sqlite` (the default agent store, synthetic cases only).
The agent store's rows are Pi session entries, so `openclaw.sqlite` follows the
[Pi](#pi) profile under the OpenClaw identity and tool table, without its
compressed rows; see the [OpenClaw compatibility
boundary](source-validation-matrix.md#openclaw-compatibility-boundary). The
table describes `openclaw.agents`.

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | Role-based records are parsed. |
| Tool calls and results | Full | Tool names, arguments, and result content are parsed. |
| Model, provider, agent | Full | Preserved when reported; the agent has a source-specific default. |
| Workspace | Absent | Not available. |
| Timestamp | Partial | Present on some records. |
| Session ID | Full | Source-reported value only. A missing session id is replay unverifiable. |
| Process ID and exit code | Absent | Not reported. |
| Call ID, error state, content parts | Partial | Preserved when the source reports them. Missing IDs are not fabricated. |

The canonical adapter reports ToolCall and UserContext **Supported**
and ToolExecution **Unknown**.

### Qwen CLI

Source: `qwen.projects` (JSONL).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | Role-based records are parsed, including Gemini `parts[].text`. Thought and media parts are dropped. `system` session events are counted, not projected. |
| Tool calls and results | Full | Tool names, arguments, and result content are parsed, including Gemini `functionCall` and `functionResponse` parts correlated on their `id`. |
| Model, provider, agent | Full | Preserved when reported. |
| Workspace | Absent | Not available. |
| Timestamp | Partial | Present on some records. |
| Session ID | Full | Source-reported value only. A missing session id is replay unverifiable. |
| Process ID and exit code | Absent | Not reported. |
| Call ID, error state, content parts | Partial | Preserved when the source reports them. Missing IDs are not fabricated. |

The canonical adapter reports ToolCall and UserContext **Supported**
and ToolExecution **Unknown**.

### OpenCode

Source: `opencode.sqlite`.

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | Legacy message and part data, or OpenCode v2 `session_message` user text and assistant text entries. Reasoning is not retained. |
| Tool calls and results | Full | Legacy tool parts keep their direct lifecycle. v2 tool entries emit a request and, when terminal, a returned result; long authored text (commands, patches, file bodies, prompts) keeps a 64 KB budget, and v2 file tools report their `path`. Rows still over a bound are quarantined and reported by coordinates. |
| Model, provider, agent | Full | Preserved from source JSON and, for v2, the session row. |
| Workspace | Partial | Preserved only when the SQLite row reports it. |
| Timestamp and session ID | Full | SQLite rows provide source timing and session context. |
| Process ID and exit code | Partial | PID is never reported. Exit code is reported only for v2 user shell (`!`) commands and settled v2 agent `shell` tool calls. |
| Tool execution | Partial | Legacy `running`/terminal parts report execution. v2 tool entries claim execution when `executed: true` or when a completed agent `shell` tool reports how its command settled; other local tools stay Unknown. v2 shell commands report it. |
| Call ID, error state, content parts | Partial | Reported call IDs and error states are preserved. |

The `opencode.sqlite` canonical adapter feeds the production Detection v2 source
runtime. Caller-supplied record evaluation was removed; use the
[embedding surface](embedding.md) for source scans.

### GitHub Copilot

#### Session events

Source: `copilot.session_events` (JSONL).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Partial | Main-agent original text is mapped. Transformed text and attachments are excluded; agent-authored and source-tagged user-role messages are quarantined. |
| Tool calls and results | Partial | Assistant requests correlate with `tool.execution_complete` by native call ID; start records are checked against the request name. Status and text are retained; denial is not execution evidence. Structured results are absent. |
| Model, provider, agent | Partial | The adapter identifies Copilot and accounts for the selected model at start and resume. Evidence-bearing child-agent records are quarantined, and child-agent bookkeeping is counted but ignored; provider attribution is not mapped. |
| Workspace | Absent | The session header can hold a working directory; the adapter does not project it. |
| Timestamp and session ID | Partial | The session header supplies the ID. Valid source timestamps are retained. |
| Process ID and exit code | Absent | Not reported. |
| Call ID and error state | Partial | Native call IDs and reported status are preserved. |

The canonical adapter reports ToolCall and UserContext **Supported** and
ToolExecution **Unknown**. System and reasoning content is not mapped.

#### Process logs

Source: `copilot.process_log`.

The capabilities below describe the existing accumulated-output process-log
adapter. Copilot 1.0.117 default process logs do not contain the adapter's
expected records in the sampled Linux sessions. Process logs under `~/.copilot`
or `COPILOT_HOME` are not discovered. See
[qualification evidence](session-sources.md#copilot-cli-qualification-gap).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Lossy | Process logs do not contain full conversation context. |
| Tool calls | Full | Function-call arrays provide name, arguments, and optional call ID. |
| Tool results | Partial | Present only on some function-call records. |
| Model and provider | Partial | Not populated on every record. |
| Agent | Full | The adapter identifies Copilot. |
| Workspace | Partial | Workspace initialization records provide a UUID. |
| Timestamp | Partial | Leading RFC3339 timestamps are preserved when present. |
| Session ID | Full | Derived from workspace initialization. |
| Process ID | Partial | May be present in the filename but is not extracted. |
| Exit code and error state | Absent | Not reported. |
| Call ID | Full | Preserved when reported. |
| Content parts | Absent | Not present in process logs. |

The canonical adapter reports ToolCall **Supported**, UserContext
**Unsupported**, and ToolExecution **Unknown**.

### Pi

Source: `pi.sessions` (JSONL, session format version 3).

| Capability | Status | Notes |
| --- | --- | --- |
| User and assistant messages | Full | `user` and `assistant` message entries. Reasoning and images are not retained. System prompts, extension messages and branch and compaction summaries are injected context and are not projected. |
| Tool calls and results | Full | Assistant `toolCall` blocks and `toolResult` messages, correlated by call ID. Built-in `bash`, `powershell`, `read`, `write`, `edit`, `grep`, `find` and `ls` report their kind and operands. A namespaced (extension or MCP) tool keeps its name and arguments only. |
| User shell commands | Full | A `!` command (`bashExecution`) is a shell result with its command, output and exit code. |
| Model and provider | Full | From assistant messages and `model_change` entries. |
| Agent | Absent | Not reported. |
| Workspace | Absent | The session header's `cwd` is not retained. |
| Timestamp and session ID | Full | Every entry has a timestamp; the session header names the session for the whole file. |
| Process ID | Absent | Not reported. |
| Exit code | Partial | `!` commands only; agent `bash` results carry none. |
| Call ID, error state, content parts | Full | As reported. |

The canonical adapter reports ToolCall and UserContext **Supported**
and ToolExecution **Unknown**. Detailed scans produce `ActionRecordV2`
values for Pi. The frozen `ActionRecordV1` schema predates the client.

## Cross-source implications

- Copilot process-log detections cannot rely on user-context matching; session events can supply it.
- Model/provider attribution is weaker for Copilot and Claude Code.
- Workspace correlation is available only from some Codex and Copilot records.
- Error-based detection remains limited by each source's canonical evidence.
- Call-ID availability remains source-dependent; missing IDs are not fabricated.

## Related documents

- [Source Validation Matrix](source-validation-matrix.md)
- [Session Sources](session-sources.md)
