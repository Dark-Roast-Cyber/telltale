# Antigravity CLI 1.5.30 hook payloads

| Item | Value |
| --- | --- |
| Harness | Google Antigravity CLI `1.5.30`, vendor release asset `agy_cli_linux_x64.tar.gz`, SHA-256 `716f4af3c71492cb6b42a71bce39cce7f861c301f6919ba5348c295adb036060` |
| Captured | 2026-12-30, Linux x86_64, `agy -p` with `--dangerously-skip-permissions` |
| Command | `scripts/hooks/harness/antigravity-cli-e2e.py capture capture-subagent` |
| Model | Scripted loopback model (`mock-gemini.py`); no Google account, no model tokens |
| Evidence level | Capture |

CLI 1.5.26 sent the same events with the same keys, key order and types for
`capture`. `capture-subagent` was run on 1.5.30 only. Nothing was captured from
the desktop app, the IDE or an interactive session.

Each line is `{"event", "payload"}`. `payload` is the hook's stdin. The run
directory became `/synthetic/home` and `/synthetic/work` and conversation IDs
became counters; nothing else was changed. The call IDs come from the scripted
model.

## Files

| File | Shapes |
| --- | --- |
| `lifecycle.jsonl` | `SessionStart`; `PreToolUse` and `PostToolUse` for `run_command`, `write_file`, `read_file`, `edit_file`, two parallel commands, a command that exits 2 (its `error` is empty) and `call_mcp_tool`; `Stop` |
| `subagent.jsonl` | `define_subagent`, `invoke_subagent`, the subagent's own `SessionStart`, call and `Stop`, and the parent's two `Stop` events, the first with `fullyIdle: false` |

## What the payloads show

- Keys are in alphabetical order, so `hookEventName` comes before `toolCall`.
  The published examples show the opposite order.
- A subagent has its own `conversationId` and its parent's `rootConversationId`.
- The two calls of a parallel step were run one after the other, each with its
  own `stepIdx`.
- No payload names the CLI version, the run mode or the permission mode.
