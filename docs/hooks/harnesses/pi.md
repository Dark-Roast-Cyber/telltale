# Pi: extension contract

Pi (`@earendil-works/pi-coding-agent`) has no command hooks. It runs
in-process TypeScript or JavaScript extensions. Telltale reaches Pi through a
forwarding extension, `scripts/hooks/pi-extension.mjs`, which hands each
`tool_call` to `telltale hooks pi hook`. This works like the
[OpenCode v2 pilot](opencode.md#v2-pilot-design): it forwards requests only
and is installed by hand.

Evidence is **Docs/Src** at source tag
[`v1.7.0`](https://github.com/earendil-works/pi/tree/v1.7.0) (commit
`fb0fe823539f6d04850f6e34748c01f01f212e1f`), checked 2026-11-29. No Pi binary
has been run with this extension, so there is no **Capture** or **E2E**
evidence yet. The payload fixtures under
`crates/telltale/tests/hooks/fixtures/pi/1.7.0-synthetic/` are synthetic and
were written from the source.

## Configuration and scope

| Location | Scope | Source |
| --- | --- | --- |
| `~/.pi/agent/extensions/*.ts` or `*.js` (one level deep, or `*/index.ts`) | User | `docs/extensions.md` "Extension Locations" |
| `.pi/extensions/` | Project, loaded only after the project is trusted | same |
| `extensions` and `packages` in `~/.pi/agent/settings.json` and `.pi/settings.json` | Extra paths and packages; project settings override user settings | `docs/settings.md` |
| `-e` / `--extension <path>` | One run | `src/cli/args.ts` |

`PI_CODING_AGENT_DIR` or `--agent-dir` replaces `~/.pi/agent`
(`src/config.ts`, `src/cli/args.ts`). `--no-extensions` (`-ne`) turns off
extension discovery and built-in extensions; paths given with `-e` still
load. `--no-approve` (`-na`) ignores project-local files for one run.

## Payload (Docs/Src)

A `tool_call` handler gets `(event, ctx)`:

- `event`: `{type: "tool_call", toolName, toolCallId, parentToolCallId?, input}`
  (`src/core/extensions/types.ts`, `ToolCallEvent`). `input` is the call's
  validated arguments and can be changed. A call that another tool made, such
  as one from a `codemode` script, has `parentToolCallId` set, and its
  `toolCallId` is `<parent id>/<n>`.
- `ctx.cwd`, plus `ctx.sessionManager.getSessionId()` and the session file.
  `ctx.hasUI` is false in print (`-p`) and JSON modes.

Built-in tools and their argument keys, which match the Pi tool table
(`crates/telltale-sources/src/sources/pi/tools.rs`): `bash {command}`,
`powershell {command}`, `read {path}`, `write {path, content}`,
`edit {path, edits: [{oldText, newText}]}`, and `grep`, `find` and `ls`,
whose `path` is optional. Extension tools and MCP tools keep their own names
and inputs.

## Enforcement (Docs/Src)

| Question | Answer | Source |
| --- | --- | --- |
| Pre-execution event | `tool_call`, after `tool_execution_start` and before the tool runs, nested calls included | `docs/extensions.md`; `src/core/agent-session.ts` `_beforeToolCall` |
| Block | Return `{block: true, reason}`. The call gets an error result and does not run | `packages/agent/src/agent-loop.ts` `prepareToolCall` |
| A handler that throws | Also blocks: the error becomes the call's result | `src/core/extensions/runner.ts` `emitToolCall`; `agent-session.ts` |
| Timeout | None. Pi waits for the handler; the extension sets its own deadline | `runner.ts` |
| Extension fails to load (syntax error, factory throws) | Pi logs the error and starts without the extension, so startup **fails open** | `src/core/extensions/loader.ts` `loadExtensionsInternal` |
| Ask | No hook-level ask. An extension could prompt with `ctx.ui.confirm` when `ctx.hasUI`, but the forwarding extension does not, so `can_ask` is false and an `ask` is returned as a deny | `docs/extensions.md` |
| Unknown tool or invalid arguments | Rejected before `tool_call`; never runs | `docs/extensions.md` "Lifecycle Overview" |
| Handler order | Extensions run in load order. A later handler can still change `input` after Telltale has evaluated it | `docs/extensions.md` "Handler Composition" |
| User `!` commands | `user_bash`, not forwarded: the user typed them | `docs/extensions.md` |

## Adapter design

- The request (`telltale.pi.v1`) is
  `{protocol, hook_event: "tool_call", occurrence, cwd, session_id, event}`.
  `event` is Pi's `ToolCallEvent`, unchanged. Each callback gets a random
  `occurrence`, which is the correlation key. Pi's `toolCallId` is not used
  because a top-level ID comes from the model provider and is not guaranteed
  to be unique across turns.
- Calls are journaled as Pi sent them and read with Pi's tool table. Records
  carry the `pi` client and the `pi.hooks` source. Their `telltale[]` entries
  are `telltale.action.v2` records, because frozen action record v1 cannot
  name `pi` ([envelope addendum](../adr/0005-telemetry-envelope.md#addendum-2026-11-29-action-record-versions)).
- Requests only. `tool_result` and `tool_execution_end` are not forwarded, so
  outcomes stay unknown. `input` carries text sent by extensions as well as
  text the user typed, so `can_grant` is false.
- Self-protection, recorded only unless
  [`hooks.harness_protection`](../README.md#harness-protection) asks for more:
  `rules/pi-self-protection.yaml` covers writes, shell
  writers, redirects and `git rm`/`git mv` on Pi extension directories and
  settings files. It also covers launches that drop the extension:
  `--no-extensions`, `-ne`, `--agent-dir` and `PI_CODING_AGENT_DIR=`. A
  resolved custom `PI_CODING_AGENT_DIR` gets a generated rule. `pi` and the
  `@earendil-works/pi-coding-agent` and `@mariozechner/pi-coding-agent`
  packages are in the shared launcher and package lists.

### Install the extension

The extension is `scripts/hooks/pi-extension.mjs`. It uses Node built-ins only
and has no npm dependencies. Copy it to an absolute path that the operator
owns. Then create `~/.pi/agent/extensions/telltale.js`:

```js
import { createExtension } from "/absolute/operator-owned/pi-extension.mjs"
export default createExtension({
  executable: "/absolute/operator-owned/telltale",
  configDirs: ["/absolute/operator-owned/telltale-config"],
  mode: "detect_only",
})
```

To enforce, set `hooks.mode: enforce` in the config root **and**
`mode: "enforce"` in the wrapper. `telltale hooks pi settings` prints no
document. The options, limits, reply framing and failure policy are the
OpenCode pilot's ([install the pilot](opencode.md#install-the-pilot)); the
transport is a copy of that plugin's. `onError: "deny"`, the default, returns
`{block: true, reason: "Telltale: hook unavailable; tool call denied"}` in
enforce mode when the hook cannot be reached. Detect-only never blocks.

### What Telltale cannot control

As for [OpenCode](opencode.md#what-telltale-cannot-control): with the
`executable` missing, `detect_only` runs every call and `enforce` denies every
call unless `onError: "noop"`. An extension that does not load (its file gone, a
syntax error, an option outside its bounds) is logged and Pi starts without it,
so every call runs, in `enforce` too. Remove `telltale.js` before the binary or
`pi-extension.mjs`.

## Platforms

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Paths | `~/.pi/agent` | `~/.pi/agent` | `%USERPROFILE%\.pi\agent` |
| Spawn | Direct, no shell, own process group | Same as Linux | Direct, no shell. `executable` must be an `.exe`, because Node refuses `.cmd` and `.bat` without a shell. Use a `file:///C:/...` URL in the wrapper's `import` |
| Timeout cleanup | Kills the process group | Same as Linux | Kills the direct child; subtree cleanup not qualified |
| Evaluator | `TELLTALE_HOOKS_EVALUATOR=0`: in-process | Same | In-process (the named-pipe evaluator is out of scope) |
| Evidence | Process tests of the extension (synthetic) | None | None |

## Remaining gates

- **Capture:** record `tool_call` payloads from a pinned Pi with a scripted
  model, including `codemode` nested calls, an MCP tool, `--no-session`, and
  print and JSON modes. Replace the synthetic fixtures.
- **E2E:** with the documented install, pair a runnable control with a denied
  twin for a built-in tool and for a nested call. Check that an extension load
  failure starts Pi without Telltale, and that a later extension's change to
  `input` is not evaluated.
- Test the forwarding extension on macOS and Windows: the spawn, the deadline
  and the `file://` import.
