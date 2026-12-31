# Cursor: hook contract

**Experimental.** The adapter was written from the code of `cursor-agent`
2026.08.04-aaa8809 and the vendor's
[hook reference](https://cursor.com/docs/hooks), both read 2026-12-30. No hook
was run in a real Cursor, and the desktop app was not inspected, so there is no
**Capture** or **E2E** evidence. The payload fixtures under
`crates/telltale/tests/hooks/fixtures/cursor/2026.08.04-synthetic/` are
synthetic.

`cursor` covers what reads `~/.cursor/hooks.json`: the desktop app and the
`cursor-agent` CLI. The vendor renamed Cursor to Grok Build on 2026-11-30. The
newer `grok` CLI keeps its files elsewhere, has another hook format and is not
covered.

Evidence below is **Src** (read in the shipped code) unless a row says
otherwise.

## Install one hook, not two

Cursor also runs the hooks in Claude Code's settings files:
`~/.claude/settings.json`, `.claude/settings.json` and
`.claude/settings.local.json`. The CLI always does; in the desktop app it is a
setting (**Docs**). If a Telltale hook is in both places, each call is evaluated
twice and adds to the session's risk twice. Telltale does not remove the second
evaluation.

| | Cursor's own `hooks.json` | The Claude Code hook that Cursor imports |
| --- | --- | --- |
| Denied calls | Blocked | Blocked |
| Client on the records | `cursor` | `cursor` |
| `failClosed` | Yes, with `--fail-closed` | No: Cursor turns it off |
| Failed and denied calls reported | Yes | No: `PostToolUseFailure` is not imported |

Use Cursor's own hook, unless one Claude Code hook for both harnesses matters
more than failing closed.

A Cursor payload that reaches `telltale hooks claude-code hook` is recognized by
its event name in Cursor's spelling (`preToolUse`) together with `cursor_version`,
or with `conversation_id` and `generation_id` when the payload was cut short. It
is then handled as if it had reached `telltale hooks cursor hook`, also when the
configuration does not load, because Cursor does not read Claude Code's older
flat deny.

A payload that names its event as Claude Code does (`PreToolUse`) stays with the
Claude Code adapter whatever other fields it has, because Claude Code would ignore
a deny in Cursor's form. So does one cut short before any event name, which Cursor
writes after the tool input: it is blocked with exit status 2, which stops the call in
both, unless `on_error` and `on_unevaluable` are both `allow`. Its record says
`claude-code`.

## Configuration

`telltale hooks cursor settings [--fail-closed] [COMMAND]` prints the whole
file. Cursor rejects a file with an event name it does not know, so merge by
hand into a file that exists.

| Location | Scope |
| --- | --- |
| `~/.cursor/hooks.json` | User |
| `<project>/.cursor/hooks.json` | Project |
| `~/.cursor/managed/` | Team, written by Cursor |
| `/etc/cursor/hooks.json`; `/Library/Application Support/Cursor/hooks.json`; `C:\ProgramData\Cursor\hooks.json` | Organization |

`CURSOR_CONFIG_DIR` and `CURSOR_DATA_DIR` do not move the hook files.

With the `telltale` binary removed or moved, every call runs, unrecorded; with
`--fail-closed` Cursor blocks every call instead, in detect-only mode too. Take
the entries out before the binary
([upgrade](../README.md#upgrade-or-move-the-binary), [remove](../README.md#remove)).

## Payload

Every event has `conversation_id`, `session_id` (the same value),
`generation_id`, `hook_event_name`, `cursor_version`, `workspace_roots` and
`user_email`. The conversation ID also names the transcript file, so hook and
[session records](../../session-sources.md) of one conversation have the same
session. Telltale never reads `user_email`, and no record holds it.

| Event | Fields | Read as |
| --- | --- | --- |
| `preToolUse` | `tool_name`, `tool_input`, `tool_use_id`, `cwd` | The request, evaluated |
| `postToolUse` | the same, `tool_output`, `duration` | The result |
| `postToolUseFailure` | the same, `error_message`, `failure_type`, `is_interrupt` | A failed or interrupted call; with `permission_denied`, one that did not run |

Tool inputs are Cursor's own. An edit arrives as `Write` with the whole
resulting file. `crates/telltale-sources/src/sources/cursor/tools.rs` lists the
tools.

## Enforcement

| Question | Answer |
| --- | --- |
| Deny | `{"permission": "deny", "user_message", "agent_message"}`. Exit 2 also denies |
| Ask | Accepted on `preToolUse` and ignored: the call runs. So an `ask` is returned as a deny |
| No opinion | `{}`. With `failClosed`, no output is a failed hook and blocks the call, so the hook prints `{}` in detect-only mode too |
| Hook fails, crashes or times out | The call runs, unless the entry has `failClosed: true` |
| Timeout | 60 s; the generated file states it |

## Gaps

- Input to a shell that is already running (`WriteShellStdin`) reaches the hook
  as a length. What is typed there is not seen.
- An MCP call names its tool but not its server.
- The rules on launching another harness without its hooks know `cursor` and
  `cursor-agent`. The CLI can also be started as `agent`, and that is not covered:
  the word is common in commands and paths, so the rules would stop unrelated
  commands.
- `beforeShellExecution`, `beforeMCPExecution` and `beforeReadFile` are not
  used. The first two would decide the same call again, and have no call ID.
- A command refused at Cursor's own prompt may still be reported as finished
  (inferred from the code).
- Cloud agents do not run user hooks (**Docs**).
- `telltale hooks status` does not yet warn when both hooks are installed.

## Remaining gates

- **Capture:** payloads of each event from a real CLI and desktop app.
- **E2E:** a runnable control and a denied twin for `Shell`, `Write` and an MCP
  tool, with each hook of the table above; a hook that crashes, with and without
  `failClosed`.
- macOS and Windows.
