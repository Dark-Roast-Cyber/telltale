# Harness capability matrix

Evidence levels: **E2E** = verified by a real harness run in this repository
(canary method); **Capture** = observed in captured payloads; **Bin** =
confirmed in the shipped binary; **Docs/Src** = from official docs or pinned
source via desk research (full report);
**3P** = third-party only; **?** = unknown.

[Integrated qualification, 2026-11-17](e2e/2026-11-17-integrated-pilot.md)
adds narrow scripted-model command pairs for Claude **2.1.327**, Copilot
**1.0.105**, Codex **0.166.0**, and standalone OpenCode **2.2.5**. These are
not wholesale requalification of the historical mode tables below.

### OpenCode v2 request-only pilot

The [manual plugin install](harnesses/opencode.md#install-the-pilot) forwards
only `execute.before`. E2E at **2.2.5**, Linux standalone, scripted model:
ordinary and inner MCP controls/denials, three concurrent identical inner
requests with distinct occurrence IDs, a runnable sibling, detect-only,
missing/invalid/hung/lost subprocess replies and explicit failure no-op.
Initialization failure still permits the call (upstream fail-open).
Service mode, complete artifact self-protection, automatic installation and
terminal settlement are **not qualified**. No outcome is inferred from an
outer success or a returned decision. Process-only stress/reaping tests are
regressions, not harness qualification.

### Pi request-only extension

The [manual extension install](harnesses/pi.md#install-the-extension)
forwards only `tool_call`, nested calls included, and blocks with
`{block: true, reason}`. Every claim is **Docs/Src** at source tag `v1.7.0`:
the pre-execution event, blocking by result or throw, no handler timeout,
fail-open when the extension does not load, and no hook-level ask.
Records carry v2 action records for the `pi` client
([addendum](adr/0005-telemetry-envelope.md#addendum-2026-11-29-action-record-versions)).
No Pi binary has been run with the extension: capture, enforcement and
macOS/Windows behavior are **not qualified**.

### Cursor (experimental)

The [contract](harnesses/cursor.md) was read in the code of `cursor-agent`
2026.08.04 (**Src**). Read there, not run: a `deny` or exit 2 on `preToolUse`
stops the call, an `ask` does not, and a failed hook lets the call run unless
its entry has `failClosed: true`. Telltale returns an `ask` as a deny. Capture,
enforcement, the desktop app, macOS and Windows are **not qualified**.

### Antigravity (experimental)

**Needs CLI 1.5.27 or later**: the vendor's changelog says earlier versions
silently ignored a hook's `deny` on some tools. **E2E** at CLI 1.5.30, Linux,
print mode, scripted model: permitted control and denied twin joined to one call,
deny in a subagent and under `--dangerously-skip-permissions`, ask returned as
deny, and a refused write to the hook file (now only from [harness
protection](README.md#harness-protection) `standard` up). A returned `ask` does **not** stop a
call that an allow rule or that flag covers, and every hook failure lets the call
run, with no fail-closed option (E2E at 1.5.26 and 1.5.30). At 1.5.26 a stub deny
blocked all 18 offered tools; the changelog's case was not reproduced. **Not
qualified:** the desktop app (its version with the fix is unknown), the IDE,
interactive use, macOS, Windows and a real model
([results](e2e/2026-12-30-antigravity-cli-1.5.30.md),
[contract](harnesses/antigravity.md)).

## Implementation status

| Harness | Version pinned | Adapter | Real enforcement tests |
| --- | --- | --- | --- |
| Claude Code | 2.1.318 | Implemented | Yes ([results](e2e/2026-11-04-claude-code-2.1.318.md)) |
| GitHub Copilot CLI | 1.0.105 | Implemented | Yes, scripted model ([results](e2e/2026-11-04-copilot-cli-1.0.105.md)); real-model run pending () |
| OpenAI Codex CLI | 0.166.0 (rust-v0.166.0) | Implemented | Yes, scripted model; real-model run pending ([results](e2e/2026-11-04-codex-cli-0.166.0.md)) |
| OpenCode v2 (request-only pilot) | 2.2.5 | Implemented | Standalone pilot; settlement and service qualification remain limited ([contract](harnesses/opencode.md)) |
| Pi (request-only extension) | 1.7.0 (source only) | Implemented | None yet: no capture or real run; process tests of the extension and synthetic payloads only ([contract](harnesses/pi.md)) |
| Cursor (experimental) | 2026.08.04 (`cursor-agent`, code only) | Implemented | None: no capture or real run, synthetic payloads only ([contract](harnesses/cursor.md)) |
| Google Antigravity (experimental) | CLI 1.5.30; app unpinned | Implemented | CLI: yes, print mode, scripted model ([results](e2e/2026-12-30-antigravity-cli-1.5.30.md)). Desktop app: none |
| Gemini CLI | 0.66.0 | Not started | — |
| OpenClaw | 2026.10.10 | Not started | — |
| Hermes Agent | 0.19.0 | Not started | — |

## Claude Code 2.1.318

| Capability | Status | Evidence |
| --- | --- | --- |
| Pre-execution interception (`PreToolUse`) | Yes, fires before permission rules | Capture (deny-ruled `rm` still hit PreToolUse) |
| Pending call in transcript at PreToolUse | **No** | Capture |
| Hook `deny` enforced | Yes, default mode | E2E |
| Hook `deny` enforced in `bypassPermissions` | Yes | E2E |
| Hook `deny` enforced in subagents | Yes, payload has `agent_id`/`agent_type` | E2E, Capture |
| `ask` | Yes; headless `-p` declines (no approver); interactive approval runs the call and settles `proceeded_after_ask` | E2E (headless and tmux-driven interactive) |
| Decision values | allow, deny, ask, defer (`defer` ends a `-p` turn with `stop_reason: tool_deferred`; call not run) | Bin, E2E |
| Grant line (`hooks.grants.enabled`) | Taken from `UserPromptSubmit`; a payload with an `agent_id` is refused. The hook prints `systemMessage` for the person and `additionalContext` for the model, saying what was allowed; Claude Code shows the `systemMessage` to the person and passes the context to the model | E2E (2.1.330, scripted model: [grants](e2e/2026-11-22-claude-code-2.1.330-grants.md)), Bin |
| Post-execution | `PostToolUse` (result), `PostToolUseFailure` (non-zero exit, `error`, `is_interrupt`), `PostToolBatch` (all calls, incl. denied, with the text the model saw) | Capture |
| Permission prompt notification | `PermissionRequest`, no `tool_use_id`, fires in `-p` | Capture |
| Default failure behavior | Fail-open on crash/non-zero exit | E2E |
| Fail-closed option | `onFailure: "block"` on the **hook entry**; ignored at matcher level | E2E, Bin |
| Hooks disabled by agent-reachable means | `--bare` / `CLAUDE_CODE_SIMPLE` disables settings, flag, policy and plugin hooks; editing settings files | Bin; mitigated in part by rules |
| Admin lock-down | Managed settings, `allowManagedHooksOnly` | Bin, Docs |
| MCP tools | `mcp__<server>__<tool>`, `mcp_server: {name, source}` in `PreToolUse`/`PostToolUse`/`PostToolBatch`; arguments evaluated; deny honored | E2E, Capture |
| Classifier denial (`PermissionDenied`) | Fires only for auto-mode classifier denials (not hook denies, not deny rules); payload `tool_use_id`, `reason`, `mcp_server` | Docs (3 headless probes did not trigger it) |
| Default hook timeout | 600 s (fragment sets 30 s on tool events) | Docs |
| Hook timeout shorter than run time | Hook killed, call runs (fail-open, no decision); `onFailure: "block"` on the hook entry blocks the call | E2E |

### Which tool paths reach `PreToolUse` (2.1.318)

| Tool or path | `PreToolUse` fires | Evidence |
| --- | --- | --- |
| `Bash`, `Read`, `Write`, `Edit`, `Agent` | Yes | Capture, E2E |
| `mcp__<server>__<tool>` | Yes, plus `ToolSearch` when the tool is deferred | Capture, E2E |
| `WebSearch`, `WebFetch` | Yes (client-side tool wrappers; `PostToolUse` carries the result) | E2E |
| `ToolSearch` | Yes | Capture |
| `@file` mention in the prompt | **No**: content inserted at prompt build time, no `Read` call (`CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` forces a tool call) | E2E, Docs |
| `TodoWrite` | n/a in `-p` (tool unavailable); interactive unverified | E2E |
| `Glob`, `Grep` | Unverified: the model substituted `Bash` in the probe | E2E (inconclusive) |
| `EndConversation` | **No** | Docs |
| `/skill` typed directly | **No** for the `Skill` tool (`UserPromptExpansion` covers it) | Docs |
| Calls rejected by input validation | **No** (neither `PreToolUse` nor `PostToolUseFailure`) | Docs |

## Codex CLI 0.166.0 (adapter)

E2E here means: real Codex 0.166.0, this adapter, Linux x86-64, a **scripted
model**, canary checked ([results](e2e/2026-11-04-codex-cli-0.166.0.md)).
It says how Codex enforces the adapter's output, not how a real model behaves.
Unless a row names another path, hooks were trusted with
`--dangerously-bypass-hook-trust` and decisions were served in-process.

| Capability | Status | Evidence |
| --- | --- | --- |
| Adapter deny enforced, bypass flag | Yes (`hookSpecificOutput` deny, non-empty reason), main agent and subagent | E2E |
| Adapter deny enforced, documented install | Yes: hooks trusted through the real TUI startup review in a pty, then `codex exec` with no bypass flag. The `/hooks` browser and a turn inside the TUI were not exercised | E2E (`trusted`) |
| Deny served by the autostarted evaluator | Yes, once it is up; the first hook autostarts it and falls back in-process | E2E (`deny-evaluator`) |
| `apply_patch` deny | Yes: a patch writing `.codex/hooks.json` is denied (from harness protection `standard` up) through native evaluation and the file is not created; a benign patch applies | E2E (`patch-deny`, `patch-allow`) |
| Policy `ask` | Returned as deny (Codex cannot ask; a returned ask would run). The reason tells the model to ask the user; what a model does with it was not measured | E2E for the deny; Bin for the reason text |
| Grant line (`hooks.grants.enabled`) | Taken from the main agent's `UserPromptSubmit`; a subagent's is refused by its `agent_id`. No output for the event | Bin; payload shapes from Capture. Not exercised with a live harness |
| Allow | Nothing printed, call runs | E2E |
| Correlation | `session:agent:turn:tool_use_id`, escaped; settled by PostToolUse, `Stop`, `SubagentStop` | E2E, Capture |
| Hook failure (crash, timeout, missing binary) | **Fails open**, no option | E2E |
| Damaged hook payload, tool call | Answered on stdout with the stricter of `on_error` and `on_unevaluable`, and honored. Naming no event: denied unless both `on_error` and `on_unevaluable` are `allow`, where it exits 1 and the call runs | E2E (`damaged-pre-*`, `damaged-all-renamed`, via a wrapper that damages stdin) |
| Damaged hook payload, `Stop` | Exits 1 or gets an inert deny, so no continuation prompt and the turn ends | E2E (`damaged-stop-*`) |
| Untrusted hook | Never runs (install needs the one-time trust step) | E2E |
| Trust scope | Per handler: changing a handler un-trusts it and the call runs; reformatting or editing another handler does not; replacing the program at a trusted path keeps trust | E2E |
| `settings --fail-closed` | Refused (no Codex equivalent) | Test |
| Exec-policy backstop | Refuses plain nested Codex launches with the hook absent; literal, and indirect launches escape | E2E |
| Agent removing the protections, healthy hook | Denied by rule at [harness protection](README.md#harness-protection) `standard` or `strict`, recorded only at `monitor` (default): moving the backstop or `$CODEX_HOME/hooks.json`, `codex --disable hooks`, `CODEX_HOME=<other> codex`; custom homes through the hook's environment (Windows forms unverified) | E2E (`tamper-*`) |
| Real model | Pending | — |
| Interactive use (a turn inside the TUI) | Unverified | — |
| macOS, Windows | Unverified | — |

## Copilot CLI, Codex CLI, OpenCode (hook contract verified)

E2E here means the real harness binary, stub hooks (or capture plugins), and
the canary file checked. The model is scripted (`scripts/hooks/harness/mock-model.py`),
so the results cover harness enforcement, not adapter enforcement. The Copilot
CLI column is also verified with telltale-hooks itself as the hook
([results](e2e/2026-11-04-copilot-cli-1.0.105.md)): deny
in default, `--yolo`, autopilot, PascalCase and subagent runs, ask in every
mode, fail-closed on a missing or failing hook and on invalid configuration.
Details, payloads and fixtures: [harness contracts](harnesses/README.md).

| Capability | Copilot CLI 1.0.105 | Codex CLI 0.166.0 | OpenCode v1 1.19.5 | OpenCode v2 2.2.5 |
| --- | --- | --- | --- | --- |
| Pre-execution interception | `preToolUse` / `PreToolUse` (E2E) | `PreToolUse`; user hooks need trust or they never run (E2E) | `tool.execute.before` (E2E) | `tool.execute.before`, `permission.evaluate` (E2E) |
| Shell command shape | `{command: string}` (Capture) | `Bash {command: string}`; argv tools unsupported (Capture) | `bash {command: string}` (Capture) | `shell {command: string}` (Capture) |
| Patch shape | raw string, no path (Capture) | `apply_patch {command: <patch>}`, no path (Capture) | `apply_patch {patchText}` (Capture) | `patch {patchText}`; paths only in `permission.evaluate` (Capture) |
| Stable call ID pre/post | **No** (Capture) | `tool_use_id` + `turn_id` (Capture) | `callID` (Capture) | `id`; reused by Code Mode inner calls (Capture) |
| Deny honored | flat deny or exit 2; hso on PascalCase only (E2E) | hso deny, `decision: block`, exit 2 + stderr (E2E) | throw (E2E) | throw, `Tool.Error`, evaluate `deny` (E2E) |
| Deny in subagents | Yes (E2E) | Yes (E2E) | Yes (E2E) | Yes (E2E) |
| Grant line (`hooks.grants.enabled`) | Taken from the main agent's `userPromptSubmitted`; a subagent's is `other`. No output for the event (Bin) | Taken from the main agent's `UserPromptSubmit`; a subagent's carries its `agent_id` and is refused. No output (Bin; shapes from Capture) | Not taken | Not taken: the pilot forwards no user-prompt event |
| Ask | `-p`: blocks; interactive: prompts the user, also with `--yolo`, in the flat form and in Claude's form on PascalCase (E2E); `--acp`: unknown; cloud agent: ask becomes deny (Docs) | **No: call runs** (E2E) | **No** (`permission.ask` never fires) (E2E) | evaluate `ask`: `--auto` approves, plain `run` rejects (E2E) |
| Hook allow loosens native permissions | **Yes**, even over `--deny-tool` (E2E) | No (exec-policy rules hold) (E2E) | No (no allow path) (E2E) | **Yes** over native ask; no over native deny (E2E) |
| Failure default | exit 1 / crash / missing: closed; invalid output / timeout: open (E2E) | open for every failure, no fail-closed option (E2E, Src) | load failure: silently skipped; hang: session hangs (E2E) | same as v1 (E2E) |
| Default timeout | 30 s, fail-open (E2E, Docs) | 600 s, fail-open (E2E at 3 s, Src) | none (E2E) | none (E2E) |
| Post event for executed calls | `postToolUse`, `postToolUseFailure` (Capture) | `PostToolUse` for any exit code (Capture) | `tool.execute.after` (completed only) (Capture) | `execute.after` with `status` (Capture) |
| Post event for hook-denied calls | **No** (Capture) | **No** (Capture) | No; part `state: error` event (Capture) | No `after`; `session.tool.failed` event (Capture) |
| Batch / turn settlement | `agentStop` per turn, no call list (Capture) | `Stop` per turn with `turn_id`, no call list (Capture) | per-call part state + `session.idle` (Capture) | per-call `session.tool.*` + `session.execution.*` (Capture) |
| MCP tools | `<server>-<tool>` (Capture) | `mcp__<server>__<tool>` (Capture) | `<server>_<tool>` (Capture) | only via Code Mode `execute`; inner call hooked (E2E) |
| Agent-reachable disable | trusted repo `disableAllHooks` (E2E) | `--disable hooks` (Src), change a hook handler (un-trusts) (E2E) | `run --pure` (E2E), config edits | config / plugin dir edits (Docs) |
| Admin lock-down | `/etc/github-copilot/policy.d` (Docs) | `requirements.toml` managed hooks, `allow_managed_hooks_only` (Src) | managed config (Docs) | managed config, `policies` (Docs) |

## Other harnesses (desk research, not yet verified here)

| Harness | Pre-exec block | Ask | Failure default | Fail-closed option | Notes |
| --- | --- | --- | --- | --- | --- |
| Cursor | Yes | Yes | Open | `failClosed` (3P) | Evidence is third-party only |
| Gemini CLI | Yes (`BeforeTool`) | No | Open | No | Code and docs disagree on exit codes |
| OpenClaw | Yes (`before_tool_call`) | Yes | Closed | default | Gateway architecture |
| Hermes Agent | Yes (`pre_tool_call`) | Yes | Plugins closed, shell hooks open | `fail_closed` | |

Advisory permission handling is not enforcement: a harness is listed as
enforcing only when a real run shows the denied call did not execute.

Hosted and remote platforms (Claude Code Cloud, Antigravity, OpenAI, xAI,
Copilot cloud agent, Cursor, Devin) are not covered here, and that research
is not published yet. Desktop apps and IDE extensions of the harnesses above
have not been run with Telltale; see the
[harness tracker](harness-tracker.md#reference) for what their vendors
document.
