# Claude Code adapter

Pinned and verified against Claude Code **2.1.318** (Linux x86-64). Evidence:
captured payloads in `crates/telltale/tests/hooks/fixtures/claude-code/2.1.318/`, binary strings,
and real headless runs in `docs/hooks/e2e/`.

**Integrated qualification, 2026-11-17 (E2E):** installed **2.1.327** passed
the ordinary Bash control/marker-deny pair through `telltale hooks`, using an
isolated scripted Messages provider, not a live account or model. This is
separate evidence from the 2.1.318 capture and historical real-model runs;
it does not requalify all modes ([report](../e2e/2026-11-17-integrated-pilot.md)).

## Events handled

| Hook event | Runtime event | What telltale-hooks does |
| --- | --- | --- |
| `PreToolUse` | `ToolRequested` | Evaluate with Telltale + session history; print `deny`/`ask` or nothing |
| `PostToolUse` | `ToolFinished(Completed)` | Journal result, evaluate it, settle outcome; advisory `additionalContext` if the result scores at least `action_ask` |
| `PostToolUseFailure` | `ToolFinished(Failed/Interrupted)` | Same, `is_error` result |
| `PostToolBatch` | `BatchSettled` | Calls with a pending decision and no result are `not_executed` |
| `PermissionRequest` | `PermissionPrompt` | Lifecycle record (joined to its decision by `input_sha256`; the payload has no `tool_use_id`) |
| `PermissionDenied` | `BatchSettled` (one call) | Auto mode's classifier denied the call, so it did not run: settled as `not_executed`, `established_by: PermissionDenied`. Shape from the hooks reference (`tool_use_id`, `reason`, `mcp_server`); not yet captured here |
| `UserPromptSubmit` | `UserPrompt` | Journal prompt (bounded) for context rules; telemetry keeps hash and length only. With grants on, a prompt that is a grant line as a whole allows the most recent stopped call (`CAN_GRANT = true`), and the hook prints `{"systemMessage":"...","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"..."}}`: `systemMessage` shows the user what was allowed or that nothing was, `additionalContext` gives the model the same (E2E with 2.1.330 and a scripted model: [grants](../e2e/2026-11-22-claude-code-2.1.330-grants.md); Claude Code shows the `systemMessage` as a notice and adds the context to the model's next request) |
| `SessionStart`/`SessionEnd` | lifecycle | Session end marks unsettled calls `unknown` and summarizes the ledger |
| `SubagentStart`/`SubagentStop` | lifecycle | Track `agent_id` → `agent_type` |

Other events are accepted and recorded as `lifecycle: other`.

## Output contract

- No opinion: print nothing, exit 0. `allow` is **never** printed (it would
  skip Claude Code's permission prompts).
- Deny / ask:
  `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Telltale Hooks: ... Detections: <rule ids>. Record tth:<id>."}}`
- Post-result warning:
  `{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"..."}}`
- Detect-only (the default, until the configuration says `hooks.mode: enforce`):
  nothing is printed and the exit status is 0 for every event and every
  payload. The rest of this list is what an enforcing hook answers.
- Invalid configuration that says `hooks.mode: enforce`: PreToolUse is denied
  with a "misconfigured" reason; other events exit 1 (a non-blocking error in
  Claude Code). One that does not say so is detect-only.
- Payload the hook cannot use:
  - A `PreToolUse`, even truncated or missing fields, gets the stricter of
    `on_error` and `on_unevaluable` on stdout.
  - Any other named event exits 1. Exit 2 on a `Stop` is a prompt to continue.
  - A named `PreToolUse` without its `tool_input` key is unusable and gets
    the same answer. An empty or `null` input is evaluated.
  - A payload that names no event exits 2 when the stricter of `on_error` and
    `on_unevaluable` is `ask` or `deny` (the default is `ask`), or when a
    configuration that asks for enforcement did not load, since only exit 2
    blocks a call without knowing the event. It exits 1 only when both
    policies are `allow`. Residual: if that payload was a `Stop`, Claude Code
    documents exit 2 as continuing the turn. Not run against real Claude
    Code.
  - A panic in the hook is answered like a payload it could not read, with
    an `error` record (`hook_panicked`).

## Installation choices

| Location | Agent can change it? | Use |
| --- | --- | --- |
| `~/.claude/settings.json`, `.claude/settings*.json` | Yes (self-protection rules record it, and stop it from [harness protection](../README.md#harness-protection) `standard` up) | Development, observe mode |
| Managed settings (`/etc/claude-code/managed-settings.json` on Linux) with `allowManagedHooksOnly` | No | Enforcement deployments |
| Plugin `hooks/hooks.json` | Depends on plugin management | Distribution (future issue) |

Always generate the fragment with `telltale hooks claude-code settings
[--fail-closed] "<absolute path> claude-code hook"`. Any other argument starting
with `-` prints the usage and exits 64 on every harness, so a typo cannot silently
drop `onFailure`. `--fail-closed` places
`onFailure: "block"` on the PreToolUse **hook entry**; placed on the matcher
it is silently ignored (verified). Leave the flag out for a default install:
with it Claude Code blocks a tool call whenever the hook fails or is missing,
in detect-only mode too, which is
[tamper prevention](../README.md#tamper-prevention) and an operator's choice.
Without the flag, a binary that was removed or moved lets every call run,
unrecorded; with it, every call is blocked until the entries are removed or the
binary is back. Either way take the entries out before the binary
([upgrade](../README.md#upgrade-or-move-the-binary), [remove](../README.md#remove)).

When a user config root (`$XDG_CONFIG_HOME/telltale`, else `~/.config/telltale`)
exists, `settings` appends `--user-config-dir '<root>'` to the hook command, so the
environment the harness is launched with (`HOME`, `XDG_CONFIG_HOME`) cannot move
the settings the hook reads; the system root is still read first. Without one, the
command is printed as given and stderr says it is not pinned. Generate the
settings again after creating or moving that root, and to pin a command printed by
an earlier version; `telltale hooks check --user-config-dir '<root>'` shows the
roots that hook reads.
`settings` also appends `--state-dir '<dir>'` with the state directory in use then
(`TELLTALE_HOOKS_STATE_DIR`, else `hooks.state_dir`, else the default under
`XDG_STATE_HOME` or `HOME`, on Windows `LOCALAPPDATA`), so a harness launched with
those moved keeps its session history and writes its journal, session state and
records there. A command that names its own config roots pins the state directory
the configuration in those roots resolves. The flag replaces every other source:
a later change to `hooks.state_dir` or the variable takes effect after generating
the settings again. A pinned directory that is missing is created owner-only; one
that cannot be used gets the stricter of `on_error` and `on_unevaluable`, never a
directory the environment names. `telltale hooks check --state-dir '<dir>'` shows
it as pinned.
When the configuration read then says `hooks.mode: enforce`, `settings` also
appends `--expect-enforce`: if the configuration later does not load (a pinned
root deleted, a broken file), tool calls are denied as misconfigured instead of
running detect-only. The marker never enables enforcement for a configuration
that loads. Generate the settings again after switching to enforce.

### Desktop app, IDE extensions and workspace trust

Docs, checked 2026-12-15; none of this has been run with Telltale:

- Claude Code runs hooks "in the terminal, IDE extensions, the Desktop app,
  and cloud sessions" ([hooks reference](https://code.claude.com/docs/en/hooks)).
  The [VS Code extension](https://code.claude.com/docs/en/vs-code-settings)
  shares hooks and the other settings with the CLI, and in local sessions the
  [Desktop app](https://code.claude.com/docs/en/desktop#shared-configuration)
  reads the same settings files. The Desktop app and the VS Code extension
  host Claude Code through the Agent SDK's `canUseTool` callback
  ([hooks reference](https://code.claude.com/docs/en/hooks#notification)).
  The [JetBrains plugin](https://code.claude.com/docs/en/jetbrains) bundles no
  copy of Claude Code: it runs the installed `claude` CLI in the IDE's
  terminal.
- [Workspace trust](https://code.claude.com/docs/en/hooks#workspace-trust):
  an interactive session holds back the hooks of every settings file,
  `~/.claude/settings.json` included, until the folder's workspace trust
  dialog is accepted. A `-p` or SDK session never shows the dialog and treats
  the folder as trusted. The reference does not say which rule the Desktop
  app and the VS Code extension follow. The
  [local interactive checks](../harness-testing.md#local-interactive-checks)
  accept trust in advance, so an untrusted folder is untested.
- On Windows the Desktop app
  [does not read PowerShell profiles](https://code.claude.com/docs/en/desktop#environment-variables-in-local-sessions):
  `PATH` comes from the user or system environment variables and changes
  need a Desktop restart. Hooks run with Claude Code's environment, so a hook
  command that relies on `PATH` depends on that; the generated command takes
  an absolute path to `telltale`.

## Verified behaviors (2.1.318)

- PreToolUse runs before permission rules and before the call is written to
  the transcript.
- `deny` is enforced in default and `bypassPermissions` modes and inside
  subagents; `ask` in headless `-p` is declined.
- A crashing hook fails open by default.
- `--bare` / `CLAUDE_CODE_SIMPLE` disables settings, flag, policy and plugin
  hooks (binary strings); from [harness protection](../README.md#harness-protection)
  `standard` up, enforcing hooks deny such launches by rule.
- MCP tools fire `PreToolUse`/`PostToolUse` as `mcp__<server>__<tool>` with
  an `mcp_server` object; a deny on an MCP call is honored. The model loads
  deferred tools through `ToolSearch` first, which has its own hook events
  (captured: `crates/telltale/tests/hooks/fixtures/claude-code/2.1.318/mcp-tool-*.jsonl`).
- Interactive `ask`: Claude Code shows "Hook PreToolUse:Bash requires
  confirmation for this command" with the hook's reason; after the user
  approves, `PostToolUse` arrives and the outcome is `proceeded_after_ask`
  (tmux-driven run, `scripts/hooks/harness/claude-code-interactive-ask.sh`).
- Hook `timeout` shorter than the hook's run time: the hook process is killed
  and the call runs (fail-open, no decision recorded) unless `onFailure:
  "block"` is on the hook entry, in which case the call is blocked. Keep the
  PreToolUse `timeout` well above the cold pipeline build (the fragment uses
  30 s; a cold in-process build takes about 0.3 to 0.7 s).
- `defer` from a PreToolUse hook in `-p` mode ends the turn with
  `stop_reason: "tool_deferred"` and the call does not run. telltale-hooks
  never answers `defer`.
- Paths that never reach `PreToolUse`: `@file` mentions in the prompt (the
  content is inserted while the prompt is built, no `Read` call), and
  `TodoWrite` is unavailable in `-p` mode. `WebSearch` and `WebFetch` do
  fire hooks (`docs/hooks/capability-matrix.md`).

## Not yet verified

`PermissionDenied` capture (three headless auto-mode probes: the classifier
allowed `rm -rf ./build` and `curl ... | sh` under the sandbox preamble, and
the model refused an exfiltration probe before any tool call; the adapter
handles the documented shape), `Glob`/`Grep` hook events (the model
substituted `Bash` in the probe), Windows and macOS, plugin packaging,
managed-settings install, the Desktop app and IDE extensions, a session in a
folder whose workspace trust was not accepted.
