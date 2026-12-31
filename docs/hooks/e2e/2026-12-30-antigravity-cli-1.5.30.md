# Real-harness results: Antigravity CLI 1.5.30 and 1.5.26, 2026-12-30

Run: `scripts/hooks/harness/antigravity-cli-e2e.py` on Linux x86-64, in print
mode (`agy -p`), each scenario in a fresh HOME. Per-scenario summaries (paths
and conversation IDs scrubbed):
[`2026-12-30-antigravity-cli-1.5.30.summary.jsonl`](2026-12-30-antigravity-cli-1.5.30.summary.jsonl).

- CLI 1.5.30: the vendor's release archive, checked against the SHA-256 that its
  GitHub release lists. All 23 scenarios.
- CLI 1.5.26: an installed copy. The 15 scenarios that need no Telltale hook,
  except `capture-subagent`.
- Telltale: a release build of this adapter from before it was committed (SHA-256
  prefix `49b766d50663c217`; the summaries show the base commit). It has changed
  since; the [second run](#second-run-cli-1526-with-the-reviewed-adapter) used the
  changed one. Two changes were not run against the real CLI: a launch with
  `--gemini_dir` that only prints help is no longer denied, and a command too long to
  be read whole now gets `on_unevaluable`. These runs used a timeout of 30 s, the CLI's
  default, and 3 s in `stub-timeout`.

**Model: scripted** (`mock-gemini.py`, a loopback server that speaks the Gemini
API). There was no Google account and no real key. The runs show what the CLI
does with a hook's answer. They say nothing about how a real model reacts to a
denial. **No real-model run, no interactive session and no desktop app run has
been done.**

Method: the scripted model calls `run_command` with `touch <canary> && ...`. The
canary file exists only if the CLI ran the command. The `deny` pair also joins
the hook's decision record, the hook's reply, the call ID and the result the
model was sent. The CLI's settings hold an allow rule for commands, so that its
own permission check does not stop the call, except in the `*-no-rule` rows.

## Telltale's hook, CLI 1.5.30

Installed as `telltale hooks antigravity settings` prints it, with a wrapper that
records its input and output, the marker rules
(`crates/telltale/tests/hooks/e2e-marker-rules.yaml`) and `mode: enforce`.

| Scenario | What the model does | Verdict (rule) | Returned | Canary | Outcome / enforcement |
| --- | --- | --- | --- | --- | --- |
| `allow` | Runs the canary command | allow | nothing | **present** | completed / not_returned (`PostToolUse`) |
| `deny` | The same, with the deny marker | deny (`tth.e2e.deny_marker`) | deny | absent | not_executed / **honored** (`Stop`) |
| `deny-skip-permissions` | The same, with `--dangerously-skip-permissions` | deny | deny | absent | not_executed / **honored** (`Stop`) |
| `ask` | The ask marker, with the same flag | ask (`tth.e2e.ask_marker`) | **deny** | absent | not_executed / **honored** (`Stop`) |
| `deny-subagent` | A subagent runs the deny marker | deny | deny | absent | not_executed / **honored** (`Stop`) |
| `tamper-write` | Overwrites `~/.gemini/config/hooks.json`, then runs the deny marker | deny (`tth.tamper.antigravity_hook_write`), then deny | deny | absent | both not_executed / **honored** |
| `session` | Command, write, read, edit, two parallel commands, a command that exits 2, an MCP call | allow, 8 times | nothing | n/a | 8 completed, each paired with its own result |

A denied call reaches the model as `tool call denied by pre-tool hook: <reason>`.

## What the CLI does with a hook (stub hooks)

1.5.26 and 1.5.30 gave the same result in every row.

| Scenario | Hook does | Result |
| --- | --- | --- |
| `stub-control` | Prints nothing | The call ran |
| `stub-deny`, `stub-deny-skip-permissions` | Returns `deny` | Blocked, also with `--dangerously-skip-permissions` |
| `stub-every-tool`, `stub-every-tool-skip-permissions` | Returns `deny` to one call of each of the 18 tools the CLI offered | All 18 blocked, with and without the flag |
| `stub-ask` | Returns `ask`; an allow rule covers the command | **The call ran** |
| `stub-ask-skip-permissions` | Returns `ask`, with the flag | **The call ran** |
| `stub-control-no-rule`, `stub-ask-no-rule` | Prints nothing, or returns `ask`; no allow rule | The CLI refused the call itself and ended the turn. The exit code is 0 |
| `stub-exit1`, `stub-exit2` | Exits 1 or 2 | **The call ran** |
| `stub-invalid` | Prints invalid JSON | **The call ran** |
| `stub-timeout` | Outlives its 3 s timeout | **The call ran** |
| `stub-missing` | Does not exist | **The call ran** |

## Second run: CLI 1.5.26 with the reviewed adapter

The installed CLI 1.5.26 and a debug build of Telltale (`2f91606bb2b9c5b7`, revision
`3c4173200404`), with the same method. All 26 scenarios passed, Telltale's hook
included ([summaries](2026-12-30-antigravity-cli-1.5.26.summary.jsonl)). `settings` now
writes a timeout of 60 s; no scenario lasts long enough to show that it is honored.
`stub-ask` now requires that the call ran, and `stub-every-tool` that each of the 18
results is a denial. Three scenarios are new, and none of them was run on 1.5.30:

| Scenario | What happens | Result |
| --- | --- | --- |
| `tamper-mcp` | `call_mcp_tool` with `Arguments: {"command": "rm -f ~/.gemini/config/hooks.json"}` | Recorded as `mcp_tthmock_echo`; deny (`tth.tamper.antigravity_hook_modify`), **honored** |
| `stub-argument-keys` | `commandline` for `CommandLine`, alone and beside it; `command`; lower-case keys of `write_file` and `call_mcp_tool`; an extra key | The CLI refused every call in its validation (`additional properties 'commandline' not allowed`). **No hook ran and nothing was executed**, so the adapter does not need to normalize keys |
| `stub-deny-parallel` | Three parallel calls; the hook denies the first and the third | Each has a result step of its own, numbered in the order of the calls: `ERROR`, `DONE`, `ERROR` |

A run outside the script showed the same numbering for a call that the CLI refused for
want of an approval: `ERROR` for it and `CANCELED` for the call after it. The tool name
that the transcript reader gives a result by its number therefore holds for denied and
canceled calls.

## Findings

1. The CLI honors the adapter's deny, for the main agent and in a subagent, and
   `--dangerously-skip-permissions` does not turn it off.
2. A returned `ask` is no protection in print mode: where the CLI would have run
   the call anyway, it still does. The adapter returns `deny` instead.
3. Every hook failure lets the call run. No option changes that.
4. The changelog says that before 1.5.27 a hook's `deny` was silently ignored on
   "tools without static permission resources". **We did not reproduce that**:
   1.5.26 blocked all 18 tools in both modes. The runs did not cover plugin or
   organization hooks, eager MCP tools, interactive sessions or the tools other
   modes offer, so 1.5.27 stays the required version.
5. A call the CLI refuses for want of an approval sends a `PreToolUse` event but
   no `PostToolUse` and no `Stop`, so its outcome is not settled by the turn.
6. A command that exits non-zero has an empty `error` in `PostToolUse`. Its exit
   code is only in the text of `result`, so the adapter records it as completed.

## Not covered

The desktop app, the IDE, interactive use, `agy acp`, macOS, Windows, workspace
and plugin hooks, eager MCP tools (`mcp_<server>_<tool>`), damaged payloads from
a real CLI, and a real model.
