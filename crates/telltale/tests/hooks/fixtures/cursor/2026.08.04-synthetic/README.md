# Cursor hook payloads (synthetic, not captured)

Written by hand from the code that builds these payloads, not recorded from a
running Cursor. They stand in until a capture exists; replace them with captured
payloads at a pinned version and record that run here. Do not cite them as
harness evidence.

| Item | Value |
| --- | --- |
| Harness | `cursor-agent` `2026.08.04-aaa8809` (the CLI). The desktop app was not inspected |
| Written | 2026-12-30 |
| Sources | The hook executor and the tool wrappers in that version's bundle: payload fields and their order, tool names, tool input keys |
| Evidence level | Src for the tool events. Docs for the fields of `beforeSubmitPrompt`, `stop` and `sessionEnd` |

Each line is `{"event", "synthetic", "payload"}`; `payload` is the stdin JSON.
`tool_input` comes before `hook_event_name`, as Cursor writes it. The email
address is made up; a real payload holds the account's.

## Files

| File | Shapes |
| --- | --- |
| `pre-tool-use.jsonl` | `preToolUse` for `Shell`, `Read`, `Write`, `Delete`, `Grep`, `List`, `Fetch`, an MCP tool (`MCP:<tool>`, no server name), `FetchMcpResource`, `WriteShellStdin` (the length only), and a call ID that holds a line feed (reported by another project) |
| `post-tool-use.jsonl` | `postToolUse`, and `postToolUseFailure` for an error, a denied call and an interrupted one |
| `lifecycle.jsonl` | Events Cursor raises only for imported Claude Code hooks: `beforeSubmitPrompt`, `stop`, `sessionEnd` |
