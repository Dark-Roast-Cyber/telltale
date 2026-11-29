# Pi 1.7.0 tool_call shapes (synthetic, not captured)

Synthetic `tool_call` event payloads written from Pi's published extension
API, not recorded from a Pi binary. They stand in until a capture exists;
replace them with captured payloads at a pinned version and record that run
here. Do not cite them as harness evidence.

| Item | Value |
| --- | --- |
| Harness | `@earendil-works/pi-coding-agent` `1.7.0`, source tag `v1.7.0` (commit `fb0fe823539f6d04850f6e34748c01f01f212e1f`) |
| Written | 2026-11-29 |
| Sources | `packages/coding-agent/src/core/extensions/types.ts` (`ToolCallEvent`), `packages/coding-agent/src/core/agent-session.ts` (`_beforeToolCall`), `packages/coding-agent/src/core/tools/*.ts` (built-in parameter schemas), `packages/coding-agent/src/extensions/codemode/tool.ts` (`codemode` takes `code`), `packages/coding-agent/docs/extensions.md` ("tool_call", "Calling Other Tools") |
| Evidence level | Docs/Src |

Each line is `{"event", "synthetic", "payload"}`; `payload` is the
`ToolCallEvent` a `tool_call` handler receives: `{type, toolName, toolCallId,
parentToolCallId?, input}`. A call another tool made carries
`parentToolCallId`, and its `toolCallId` is `<parent id>/<n>`.

## Files

| File | Shapes |
| --- | --- |
| `tool-call.jsonl` | `bash`, `read`, `write`, `edit` (an `edits` array of `oldText`/`newText`), `grep`, a `codemode` script and the extension tool call it makes |
