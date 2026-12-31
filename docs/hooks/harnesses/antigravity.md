# Google Antigravity: hook contract

**Experimental. Needs Antigravity CLI 1.5.27 or later.** The vendor's changelog
says that earlier versions silently ignored a hook's `deny` on some tools and ran
the call. The hook payload does not name the version, so Telltale cannot warn
about an older one: check `agy --version`. **For the desktop app it is not known
which version has that fix, and no block has been verified there.**

The CLI and the desktop app read the same user hook file. Evidence is **E2E**
for CLI 1.5.30 and 1.5.26 in print mode on Linux with a scripted model
([results](../e2e/2026-12-30-antigravity-cli-1.5.30.md)), **Capture** for CLI
1.5.26 and 1.5.30 (`crates/telltale/tests/hooks/fixtures/antigravity/1.5.30/`),
and otherwise **Docs/Src**: the [hooks reference](https://antigravity.google/docs/hooks.md)
and the [changelog](https://antigravity.google/docs/changelog.md), read
2026-12-30. Nothing has been captured from the app, the IDE or an interactive
session.

## Install

```bash
telltale hooks antigravity settings > telltale-antigravity-hooks.json
```

Save the document as `~/.gemini/config/hooks.json`, or merge its `telltale-hooks`
entry into an existing file. Keep that name: `telltale hooks status` looks for
it. In the CLI, `/hooks` lists the active hooks (Docs/Src).

| Location | Scope |
| --- | --- |
| `~/.gemini/config/hooks.json` | User; the CLI and the app |
| `.agents/hooks.json`, also `.agent/`, `_agents/`, `_agent/`, in each parent up to the repository root | Workspace; the app needs the folder to be trusted |
| A plugin's `hooks.json`; a custom agent's `hooks:` front matter | Plugin; agent |

The file maps a hook name to its events. `PreToolUse` and `PostToolUse` take
matcher groups, and `Stop` takes handlers directly. A handler is
`{type: "command", command, timeout}`, with the timeout in seconds (default 30).
`settings` writes 60 for the tool events, because a timeout lets the call run and
an evaluation can take longer than 25 seconds. The CLI honored a value of 3 (E2E).
**Whether it honors one above its default of 30 is untested.**

## Payload (Capture)

Every event has `hookEventName`, `conversationId`, `rootConversationId`, `cwd`,
`workspacePaths`, `transcriptPath`, `artifactDirectoryPath`, `modelName` and
`lastUserInput`. `PreToolUse` and `PostToolUse` add `toolCall {id, name, args}`
and `stepIdx`; `PostToolUse` adds `result` and `error`; `Stop` adds
`executionNum`, `terminationReason`, `fullyIdle`, `continuationActive` and
`error`. Nothing names the CLI version, the run mode or the permission mode.

- `toolCall.id` is the same on both events of a call.
- In a subagent, `conversationId` is the subagent's own and `rootConversationId`
  is the conversation it belongs to.
- `error` is empty for a command that exits non-zero.
- An MCP call is `call_mcp_tool {ServerName, ToolName, Arguments}`. Servers set to
  load eagerly use `mcp_<server>_<tool>` instead (Docs/Src).
- The CLI refuses a call with an argument key it does not declare, one in another
  letter case included, and no hook runs for it (Capture, 1.5.26).

## Enforcement

| Question | Answer | Evidence |
| --- | --- | --- |
| Pre-execution event | `PreToolUse` | E2E |
| Block | `{"decision": "deny", "reason": ...}` on stdout with exit 0 | E2E, main agent and subagent |
| `--dangerously-skip-permissions` | A deny still blocks | E2E |
| Returned `ask` in print mode | The call runs if an allow rule or that flag covers it; otherwise the CLI refuses it | E2E |
| Returned `ask` in an interactive session | Prompts | Docs/Src |
| Printing nothing | No opinion: the CLI's own permission check decides | E2E |
| Non-zero exit (2 included), timeout, missing binary, invalid JSON | **The call runs.** No option changes this | E2E |
| Post event for a denied call | None | Capture |

Versions before those tested (changelog): 1.5.4 added `hookEventName`, `cwd` and
`toolCall.id`, and older payloads cannot be read; 1.5.22 added
`rootConversationId` and `result`; 1.5.25 made hook failures let the call run,
where they had blocked it.

## Adapter

- Events: `PreToolUse`, `PostToolUse` and `Stop`. `Stop` settles a turn only when
  `fullyIdle` is true, because a background command may still be running.
- The session is `rootConversationId`, and a subagent's own conversation is the
  agent ID. Session transcripts have no such link: there a subagent is a session
  of its own.
- A call's key is its conversation and `toolCall.id`.
- A `call_mcp_tool` call is evaluated and recorded as the tool it reaches,
  `mcp_<server>_<tool>`, with `Arguments` as its input. Anything beside `Arguments`
  is kept, and without an object there the whole input is evaluated. The record has
  no field for the native name.
- Only a `deny` is ever printed. A policy `ask` is returned as `deny`, since the
  payload cannot tell the hook whether an `ask` would reach anyone.
- `settings --fail-closed` is refused, because no setting would make it true. With
  the `telltale` binary removed or moved, every call runs, unrecorded.
- The hook takes no [grant line](../README.md#always-for-a-project-or-for-you):
  `lastUserInput` is on every event and is not shown to be the user's.
- What the rules on Antigravity's own files stop depends on
  [`hooks.harness_protection`](../README.md#harness-protection); by default they only
  record. The verdicts named here and under the limits are those at `strict`.
- Self-protection covers `hooks.json` where Antigravity loads it (the first table and a
  plugin's root), the removal or replacement of `~/.gemini` and `~/.gemini/config`, and
  a launch of `agy` with `--gemini_dir` or `--app_data_dir`. Changes that a rule can
  read exactly are denied. The same directory or flag beside a writing program in most
  other forms asks, which this adapter returns as a deny; the forms known to be missed
  are under [limits](#limits-and-remaining-gates). Session data below `~/.gemini` is not
  protected. The rules are in
  `rules/antigravity-self-protection.yaml` and the `hook_dir_*` rules of
  `rules/telltale-hooks-self-protection.yaml`.

## Limits and remaining gates

- **Desktop app and IDE:** no capture and no control/deny run. The app needs a
  Google sign-in, so the scripted method does not reach it.
- Interactive use, `agy acp`, macOS, Windows and a real model.
- An MCP call is not attributed to the configured server: `mcp_<server>_<tool>`
  does not say where the server's name ends.
- Damaged payloads from a real CLI: covered by binary tests only.
- **Launches of the app** are not covered by the rules on harness launches, which know
  `agy` only: `antigravity` is an ordinary word and a directory name.
- **`run_workflow` scripts and `manage_task` input** are not evaluated by command rules.
  The first is a Python program and the second text for a command that is already
  running. Tool calls that a script makes are not read out of it.
- **Changes to a workspace hooks file that no rule sees:** removing the whole directory
  (`rm -rf .agents`), a copy into it that does not name the target file
  (`cp hooks.json .agents/`), a glob (`rm .agents/h*`), and a plugin's file named from
  its parent (`cd .agents/plugins && rm x/hooks.json`).
- **A writing program right after a newline or a bare `;`** escapes the rule that asks
  about the directory: `ls ~/.gemini; rm x` asks, `ls ~/.gemini;rm x` does not. This is
  so for every harness's directory. The rules on `hooks.json` do read such a command:
  `cd ~/.gemini/config;rm hooks.json` is denied.
- **These rules load for every harness, without an opt-in.** A command that removes,
  archives or rewrites `~/.gemini` as a whole therefore asks in the other harnesses too,
  or is denied where a rule reads it exactly, and is denied when it names another
  harness's directory as well. Gemini CLI also uses `~/.gemini`, so this includes work
  on its directory. A project's own `.gemini` counts too, and naming it beside a writing
  program is enough: `echo .gemini/ >> .gitignore` and `rm -rf node_modules .gemini` ask.
