# Telltale Hooks

Pre-execution monitoring and enforcement for AI agent harnesses, built on
Telltale detection and shipped in the Telltale executable as `telltale hooks`.
It is experimental. The scanner (`telltale scan`, `telltale watch`) is
detection-only and unchanged; hooks are a separate, opt-in integration.

A harness hook hands every requested tool call to `telltale hooks`, which
evaluates it with Telltale (together with the session's earlier calls, so
multi-step behavior such as download-then-execute or harvest-then-exfiltrate
is correlated) and applies host policy. Post-execution events settle what
actually happened, and every step is written as JSONL telemetry that forwards
Telltale's own action records (`ActionRecordV1`, or `ActionRecordV2` for a
client v1 cannot name, such as `pi`).

**Hooks are detect-only unless you switch enforcement on.** By default a hook
records the verdict it reached (**no opinion**, **ask** or **deny**) and
gives the harness nothing. With `hooks.mode: enforce` in the configuration it
returns ask and deny verdicts to the harness. Findings about the harness's own files
and launch stay recorded only until a [second setting](#harness-protection) asks for
more. See [Detect-only and enforce](#detect-only-and-enforce).

## Where it lives

- Library: `telltale_core::hooks` (`crates/telltale/src/hooks/`), behind the
  `hooks` Cargo feature of `telltale-core`. The feature is off by default
  and serves the CLI; it is not a supported embedding API. The library reads
  no environment and prints nothing: the CLI supplies `HooksEnvironment`
  (including the temporary directory), diagnostics and the evaluator's
  process handling (exit, abort, signal cleanup and working directory).
- CLI: `telltale hooks ...`, behind the `hooks` feature of `telltale-cli`
  (on by default; `cargo build --no-default-features` drops it).
- Configuration is the `hooks:` section of Telltale's `settings.d` YAML, read
  from the same config roots as `telltale scan`; hooks evaluate the same
  `rules.d`, `policies.d` and `overrides.d` content. State lives under
  `<state home>/telltale/hooks`. The session ledger stores a digest for a
  call, agent or turn ID, tool name or subagent type if it exceeds 256 UTF-8
  bytes, contains a control character or matches the
  [reserved form](adr/0004-decisions-and-enforcement-accounting.md).
  Session end counts up to 1,024 distinct subagents.
- The runtime reaches Telltale only through the same public facade an external
  embedder has, so it needs no private access to the detection crates.

## Build identity

Hooks run inside the Telltale executable, so the identity of a build is the
identity of that executable. Evaluator compatibility (a hook may use a running
evaluator only if both come from the same build) is a fingerprint over the
package version, the Git hash the CLI registers, the effective configuration
and rule files, and the file identity of the running executable, so a rebuilt
or replaced binary never shares an evaluator with the old one. The telemetry
field `producer.telltale_rev` is a 40-hex digest of the package version and
that Git hash: it names the Telltale release and commit that wrote a record and
is stable across reinstalls. It is not a Git object name. `telltale hooks
version` prints the inputs and the digest.

## Status

| | |
| --- | --- |
| Harnesses | Claude Code (2.1.318), GitHub Copilot CLI (1.0.105), OpenAI Codex CLI (0.166.0; fails open by design, see below). OpenCode v2 (2.2.5) is a request-only pilot with a manual plugin install: [contract](harnesses/opencode.md). Pi (1.7.0, source only) has a request-only forwarding extension with a manual install; no capture or real run yet: [contract](harnesses/pi.md). Cursor is experimental, written from the code of `cursor-agent` 2026.08.04; no capture or real run: [contract](harnesses/cursor.md). Google Antigravity is experimental: CLI 1.5.27 or later, blocks verified at 1.5.30 in print mode on Linux, desktop app unverified, fails open: [contract](harnesses/antigravity.md) |
| Codex evidence | **Linux only, scripted model; real-model run pending.** Deny (main agent, subagent, `apply_patch`, autostarted evaluator) and ask-as-deny, on the real Codex binary. Also under the documented install: trusted through the real TUI, `codex exec` with no bypass flag. Hook failures fail open: [results](e2e/2026-11-04-codex-cli-0.166.0.md) |
| Real enforcement verified | Claude Code: deny (default and `bypassPermissions` modes, subagents), ask (headless declines), self-protection, download-then-execute chain, fail-open/fail-closed behavior: [results](e2e/2026-11-04-claude-code-2.1.318.md). Copilot CLI (scripted model): deny (default, `--yolo`, autopilot, PascalCase, subagents), ask (prompts interactively, refused in `-p`), fail-closed: [results](e2e/2026-11-04-copilot-cli-1.0.105.md) |
| Latency | PreToolUse p50 19 ms in a short window and 44 to about 190 ms in a full one, depending on what it holds, with the autostarted long-lived evaluator; ~690 ms in-process fallback ([ADR 0003](adr/0003-process-model.md)) |

The November 4 reports in [`e2e/`](e2e/) are historical: they used the
standalone `telltale-hooks` binary. The
[integrated qualification](e2e/2026-11-17-integrated-pilot.md) records new
scripted-model controls/denials for the integrated executable. The
[OpenCode v2 pilot](harnesses/opencode.md#install-the-pilot) has a separate,
manual plugin install and deliberately leaves outcomes unknown. The
[Pi extension](harnesses/pi.md#install-the-extension) works the same way and
has no real-harness evidence yet.

## Where to install

The quick starts install for one user or one project, in files the agent's
OS user can change: that is monitoring, not a boundary against the agent.
The runs behind [Status](#status) used user-level files (Claude Code also a
`--settings` file). Copilot CLI reads a repository's hook file only in a
trusted folder, and Codex CLI a project's only in a trusted project.

| Harness | User or project install | Managed install, not qualified |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json`; `.claude/settings.json` | Managed settings with `allowManagedHooksOnly` |
| Copilot CLI | `~/.copilot/hooks/telltale-hooks.json`; `.github/hooks/telltale-hooks.json` | `/etc/github-copilot/policy.d/telltale-hooks.json` |
| Codex CLI | `$CODEX_HOME/hooks.json`; `.codex/hooks.json` in a trusted project. Review and trust the handlers in either scope. | Managed hooks in `requirements.toml` with `allow_managed_hooks_only` |
| Antigravity, experimental | `~/.gemini/config/hooks.json`; `.agents/hooks.json`: [contract](harnesses/antigravity.md#install) | None documented |
| OpenCode v2, Pi | A wrapper installed by hand, experimental: [OpenCode](harnesses/opencode.md#install-the-pilot), [Pi](harnesses/pi.md#install-the-extension) | OpenCode managed configuration; none recorded for Pi |
| Cursor, experimental | `~/.cursor/hooks.json`; `.cursor/hooks.json`. Not next to the Claude Code hook, which Cursor runs too: [one of the two](harnesses/cursor.md#install-one-hook-not-two) | `/etc/cursor/hooks.json` |

The managed forms come from each harness's documentation or source, and none
has been run with Telltale: nothing here shows that a user or project change
cannot turn one off. Telltale prints these files and never writes them.
After installing,
[check that the harness runs the hook](#check-that-the-harness-runs-the-hook).

### Inside OpenShell (experimental)

[OpenShell](https://github.com/NVIDIA/OpenShell) runs an agent in a sandbox and
has no hook of its own for an agent's tool calls. The agent's hooks can call
Telltale inside the sandbox instead. This was read from OpenShell v0.1.7 source
and documentation; no hook has been run in a sandbox. It needs:

- **The binary in the image**, for example the `linux-musl` build in
  `/usr/local/bin`. OpenShell's default policy lets the agent read `/usr` and
  `/etc` but not write them, so put Telltale's configuration in `/etc/telltale`
  and the harness's hook settings in its managed location where it has one.
- **No network rule** for evaluation or for writing records.
- **A way out for the records.** They stay in the sandbox's home, by default
  `~/.local/state/telltale/hooks/telemetry.jsonl`, until you download them:
  `openshell sandbox download demo .local/state/telltale/hooks/telemetry.jsonl "$HOME/sandboxes/demo-hooks.jsonl"`.

The agent runs as the same user as the hook and can change or delete those
records and the hook state, so they are not tamper-proof evidence. To scan the
agent's sessions, see
[agents inside OpenShell](../session-sources.md#agents-inside-openshell-experimental).

## Quick start (Claude Code)

```bash
cargo build --release
```

```bash
./target/release/telltale hooks check
```

Print a settings fragment and merge its `hooks` object into
`~/.claude/settings.json` (user) or `.claude/settings.json` (project): add its
entries to each event's list and keep the entries already there. Managed
settings with `allowManagedHooksOnly` are [not qualified](#where-to-install).
The generated command is `telltale hooks claude-code hook`; pass an absolute
command when `telltale` is not on the harness's `PATH`:

```bash
./target/release/telltale hooks claude-code settings "$PWD/target/release/telltale hooks claude-code hook"
```

The hook is detect-only until the configuration says `hooks.mode: enforce`
([Detect-only and enforce](#detect-only-and-enforce)), and with these settings
Claude Code runs a tool call when the hook fails. `settings --fail-closed`
makes it block instead; that is [tamper prevention](#tamper-prevention), and
an operator's choice. Details:
[harnesses/claude-code.md](harnesses/claude-code.md).

## Quick start (GitHub Copilot CLI)

Print the hook file and install it once, as
`~/.copilot/hooks/telltale-hooks.json` (`$COPILOT_HOME/hooks/` when that is
set) or in a trusted repository's `.github/hooks/`. A root-owned policy file
(`/etc/github-copilot/policy.d/telltale-hooks.json`, which `disableAllHooks`
cannot turn off) is the managed form, [not qualified](#where-to-install):

```bash
./target/release/telltale hooks copilot-cli settings "$PWD/target/release/telltale hooks copilot-cli hook" > telltale-hooks.json
```

On Windows the command runs under PowerShell: quote a path with spaces as
`& "C:\...\telltale.exe" hooks copilot-cli hook`, or every call is blocked.
Copilot blocks a tool call when the hook crashes, exits non-zero or is
missing, but lets it run when the hook times out (the file sets 60 s). That is
Copilot's own behavior for every hook, in detect-only mode too: keep the
binary at the path the hook file names. A
repository's `.claude/settings.json` Claude Code installation also runs under
Copilot and is handled as Copilot input. Details:
[harnesses/copilot-cli.md](harnesses/copilot-cli.md).

## Quick start (Codex CLI)

```bash
./target/release/telltale hooks codex-cli settings "$PWD/target/release/telltale hooks codex-cli hook" > telltale-codex-hooks.json
```

Save that file as `${CODEX_HOME:-$HOME/.codex}/hooks.json` when there is
none. When there is one, append the generated entries to the same events in
it rather than replacing it: writing over it removes its other hooks, and
Codex keys trust by file, event and position, so moving an existing handler
un-trusts it. Start `codex` interactively and use `/hooks` to review and trust
the intended handlers. Choose "Trust all and continue" only if you have
reviewed every pending handler. Codex skips untrusted user and project hooks.
Trust is per handler: changing a handler un-trusts it and the call then runs
unchecked, while reformatting the file does not, and replacing the binary at
a trusted path keeps trust. Codex
cannot ask from a hook, so every `ask` is returned as a deny that tells the
model to ask the user ([how an ask reaches the user](#how-an-ask-reaches-the-user)). Codex fails open
on every hook failure and has no fail-closed option (`settings --fail-closed`
refuses). All of this was verified on Linux with a scripted model only.
Codex can also refuse plain relaunches of itself without hooks through native
exec-policy rules. They act without the hook, in detect-only mode too, so
they are [tamper prevention](#tamper-prevention) and not part of a default
install (an enforcing hook denies removing them, for as long as it runs, from
[harness protection](#harness-protection) `standard` up):

```bash
mkdir -p "${CODEX_HOME:-$HOME/.codex}/rules"
./target/release/telltale hooks codex-cli execpolicy > "${CODEX_HOME:-$HOME/.codex}/rules/telltale-hooks.rules"
```

Details and limits: [harnesses/codex-cli.md](harnesses/codex-cli.md).

## Detect-only and enforce

One setting decides whether a hook can influence the harness, `hooks.mode` in a
Telltale `settings.d` file:

```yaml
version: 1
hooks:
  mode: observe    # default, also spelled detect: record verdicts, never return them
  # mode: enforce  # return ask and deny verdicts to the harness
```

Changing it needs no rebuild and no change to the harness settings; the next
hook invocation reads it. `telltale hooks check` prints the mode in effect.

**In detect-only mode a hook cannot block a tool call.** A harness hook can
stop a call in three ways, and one gate (`telltale_core::hooks::gate`) closes
all of them before anything else runs:

| Channel | Detect-only |
| --- | --- |
| A decision on stdout | Nothing is written to stdout, whatever was evaluated |
| A non-zero exit status (a block on Copilot CLI; exit 2 on Claude Code) | The exit status is 0 |
| Not returning in time, where the harness blocks on a failed hook (`settings --fail-closed`) | The hook gives up and exits 0 after 10 s, with an `error` record (`hook_deadline`) |

This holds on every path, not only for rule verdicts: an unreadable or
oversized payload, a failure policy of `deny` (`on_error`, `on_unevaluable`),
a session lock that stays taken, and a panic all end the same way. What the
hook would have returned is in telemetry (`decision.returned: false`), and so
is what it could not read (`error` records).

The harness still holds the call until the hook ends: a fraction of a second
with the [evaluator](architecture.md#performance), one or two without it, and
more for very large input. Only waiting is known to reach the 10 s: a session's
lock that another process holds, an evaluator that does not answer, or a badly
overloaded machine. Such a call runs without a verdict, and its record says so.
Reading the configuration is not interrupted.

There is no `hook_deadline` record where the harness ends the hook first. The
generated settings give some events 10 s or less: on Claude Code and Codex CLI
permission requests, prompts, session and subagent events, and `Stop` on Codex
CLI and Antigravity. The hooks before and after a tool call have 30 s or more.
OpenCode and Pi wrappers have
[a limit of their own](harnesses/opencode.md#install-the-pilot).

The gate opens only for a configuration that **was read and says
`hooks.mode: enforce`**. Everything else is detect-only:

| Configuration | Hook |
| --- | --- |
| None | Detect-only |
| Loaded, `hooks.mode` unset, `observe` or `detect` | Detect-only |
| Loaded, `hooks.mode: enforce` | Enforcing |
| Does not load (an unknown key or invalid value in any section, a file that is not YAML, an inverted threshold), and a `settings.d` file says `hooks.mode: enforce` | Enforcing, and tool calls are denied until it is fixed (an operator error should be loud); `config_invalid` in telemetry and on stderr |
| Does not load, and every `settings.d` file was read and none says `hooks.mode: enforce` | Detect-only on the defaults; `config_invalid` in telemetry and on stderr |
| Does not load, and a `settings.d` file or folder cannot be read, or a `--config-dir` or pinned folder is missing | As the last settings that loaded had it (below); also `settings_unreadable` |

When the configuration does not load, the hook still reads each `settings.d`
file on its own. A file that is YAML counts when it sets `hooks.mode:
enforce`; a file that is not counts when any line holds a `mode: enforce`
pair, in any quoting or style. One such file is enough, so a broken file
beside the one that enforces cannot switch enforcement off. The file may be in
another encoding than UTF-8, such as Latin-1 or UTF-16 with a byte order mark.

A `settings.d` file or folder that cannot be read, for example because of its
file mode or because it is a link to nothing, does not say whether it enforces.
Neither does a `--config-dir` or pinned folder that is gone. The hook then does
what the last settings that loaded for the harness said: if they enforced, tool
calls are denied until settings load again; otherwise it is detect-only. It says
which on stderr and writes a `settings_unreadable` error record beside
`config_invalid`.

An enforcing hook keeps an empty file `enforcing-<harness>` for this, and removes
it when settings load that do not enforce. It is in the state directory that the
environment or a pinned `--state-dir` names, or the default one, but not in one
that only `hooks.state_dir` names, because the hook could not find it there
without the settings. If the file is missing, for example because the hook did not
run since an upgrade from a version without it, or because the state directory was
cleared, the hook is detect-only. `--expect-enforce` on the hook command prevents
that. Without a `--config-dir` or a pin, a user or system folder that does not
exist is no failure: there is no configuration, and the hook is detect-only.

Some things are outside the setting, because they are installed into the
harness and act without the hook: `telltale hooks codex-cli execpolicy`
(native Codex rules that refuse nested launches) and a hook command that
cannot start at all under `settings --fail-closed` (a missing binary). No
Telltale command installs either on its own, and `hooks.mode: enforce` does
not either; see [Tamper prevention](#tamper-prevention). Copilot CLI blocks a
tool call whose hook command cannot start whatever Telltale is set to.

Verdicts recorded in detect-only mode are what each call would get on its own
score and the session's score. They are not counted as denials: the
"repeated denials" escalation counts only denials the harness was given, so
detect-only telemetry does not escalate on denials that never happened, and
switching a running session to `enforce` does not start from them.

Moving from detect-only to enforce: run detect-only, read the `decision`
records with `verdict` `ask` or `deny` (rule IDs are in `rule_ids`), tune
thresholds or disable rules with a policy document, then set
`hooks.mode: enforce`. Detect-only records the verdict that all rules reach; what
becomes of findings about a harness is a [setting of its own](#harness-protection).
Because enforcement is one line in a file the agent's OS
user can usually write, the same advice applies as for the harness settings:
when the agent is the adversary, keep the configuration where the agent cannot
write it. Put it in a root-owned config root such as `/etc/telltale` and name
that root in the hook command (`telltale hooks claude-code hook --config-dir
/etc/telltale`), so the user's own root, which would otherwise win, is not
read. On Windows the system root is `%ProgramData%\telltale`, and it is read
only when Administrators, SYSTEM and TrustedInstaller alone can change it
([install.md](../install.md#windows-system-config-root)). The self-protection rules detect writes to the config roots in both
modes, including the target of a root, folder or file that is a symlink.

## Check, switch back and remove

A generated hook command names the config roots and state directory it reads
(`--user-config-dir` or `--config-dir`, and `--state-dir`); the OpenCode and
Pi wrappers pass their `configDirs` as `--config-dir`. Give `check` and
`status` the same switches, or they read another configuration and another
records file.

### Check that the harness runs the hook

1. `telltale hooks check <switches>` loads that configuration and prints the
   mode (`detect_only` or `enforce`) and, on its `telemetry:` line, the
   records file. It exits 1 when the configuration does not load.
2. `telltale hooks status <switches>`, run from the project and with the
   harness's environment (`CODEX_HOME`, `COPILOT_HOME`), shows the harness
   `present` in the scope you installed. That is an inventory of files: it
   does not show that Codex trusts the handlers, that the harness trusts the
   project, that managed settings or `disableAllHooks` leave the file out,
   that the command's binary starts, or a hook given on the command line
   (Claude Code `--settings`, Codex `-c`).
3. The evidence is a decision record for a call you made. Start a new harness
   session, have the agent run a harmless command, and read the newest
   decision and error records in the records file:

   ```bash
   jq -c 'select(.kind == "decision" or .kind == "error") | [.recorded_at, .kind, .harness.name, .error_code, .decision.mode, .decision.verdict, .decision.returned, .decision.rule_ids]' "<records file>" | tail -n 3
   ```

   A new decision record for that call shows that the harness ran this hook
   with these switches. Without one the check has not passed, but that alone
   does not show the hook did not run: a hook that ran can leave only an
   error record (for example `config_invalid`), which `status` counts, or
   write its records to another file than the one `check` names. The last
   decision time in `status` is written by the hook and does not identify a
   call. With the
   [test signatures](#testing-enforcement) on, `echo TELLTALE_TEST_DENY`
   leaves a record with `tth.test.deny`, and `returned: false` while
   detect-only.

Check again after changing a harness file: Codex does not run a changed
handler until it is trusted again, and OpenCode and Pi start without a
wrapper that fails to load.

### From enforce back to detect-only

Change `hooks.mode: enforce` to `observe`, or remove the line, in every
`settings.d` file of the hook's roots that says it: a later root that says
`enforce` wins, and while the configuration does not load, any file that says
it keeps the hook denying ([table above](#detect-only-and-enforce)). `check`
then prints `mode: detect_only`, and the next decision record has
`decision.mode: observe` and `returned: false`. That needs no change to the
harness files, but some blocking stays:

- A hook command generated while the configuration enforced carries
  `--expect-enforce`. It does not override a valid `hooks.mode`, so a
  configuration that loads and says `observe` is detect-only, but while the
  configuration does not load (a broken file, a deleted pinned root) the hook
  still denies tool calls. To drop it, generate the settings again and
  replace only Telltale's entries; on Codex, replaced handlers run nothing
  until they are trusted again.
- What a harness does on its own does not follow `hooks.mode`
  ([tamper prevention](#tamper-prevention)): Claude Code with `onFailure:
  block` (`settings --fail-closed`) blocks every tool call while the hook
  fails, Copilot CLI blocks a call whose hook command crashes, exits non-zero
  or cannot start, the Codex exec-policy rules refuse nested launches, and an
  OpenCode or Pi wrapper with `mode: "enforce"` denies a call when it cannot
  reach the hook. Set the wrapper back to `mode: "detect_only"`.

### Upgrade or move the binary

The generated command is a bare `telltale`, which the harness finds through its
`PATH`, unless you passed `settings` another command. An OpenCode or Pi wrapper
names a path in `executable`.

- **To upgrade**, replace the binary where it is, in one step (a rename, as
  package managers do). On Windows a running `telltale.exe` cannot be replaced,
  and the evaluator is one: end the harness sessions, then end the process whose
  ID is in `evaluator.pid` in the hooks state directory
  (`%LOCALAPPDATA%\telltale\hooks` by default), after checking that it is a
  `telltale.exe`, since an evaluator that was ended leaves the file behind. A
  `telltale watch` from the same file has to stop too.
- **To move it**, install the new one first. Where a command or `executable`
  names the old path, generate the settings again or change it; for a bare
  `telltale`, see that the harness's `PATH` finds the new one. End the old
  harness sessions, which may keep the hook they loaded, start new ones, check
  them as above, and remove the old binary last. On Codex, a changed handler
  runs nothing until it is trusted again.

While the harness finds no binary, it does what the next section says.

### Remove

Switching a harness off means removing Telltale's entries from that
harness's files. Do that before the binary ever goes: with the binary gone
and the entries left, Copilot CLI blocks every tool call, and so do Claude
Code with `onFailure: block`, Cursor with `failClosed` and an OpenCode or Pi
wrapper in enforce mode; without those options, and on Codex CLI and
Antigravity, every call runs unchecked. Sessions that are already running may
keep the hook they loaded: end them before the binary goes.

1. Take out only what Telltale generated, where you put it, and keep every
   other hook and setting:
   - Claude Code: from each event under `hooks`, the entries whose command
     runs `telltale hooks claude-code hook`.
   - Copilot CLI: the `telltale-hooks.json` hook file, or Telltale's entries
     if you merged them into another file.
   - Codex CLI: the handlers in `hooks.json` whose command runs
     `telltale hooks codex-cli hook`, and `rules/telltale-hooks.rules` if you
     saved the exec-policy rules there. If removal shifts other handlers
     within the same event, review and trust those handlers again in `/hooks`
     before starting a headless run.
   - Cursor: from each event in `hooks.json`, the entries whose command runs
     `telltale hooks cursor hook`.
   - Antigravity: Telltale's named entry in `hooks.json`.
   - OpenCode, Pi: the `telltale.js` wrapper you created.
   - A managed copy: through whatever deployed it.
2. Run `telltale hooks status` again, from each project and with the
   harness's environment: no scope shows that harness `present` or
   `altered`.
3. Removing the `telltale` binary is optional and a separate step. The same
   executable runs `telltale scan` and `watch`, every other harness's hook
   and any service built on it, so keep it while any of them is in use.
   Remove it only once every use and every installation's owner (a package
   manager, a deployment tool) is accounted for, and through that owner.
   An autostarted evaluator exits on its own once it has had no request for
   `hooks.evaluator.idle_timeout_secs` (30 minutes by default).

Switching one harness off leaves in place the config roots, which `telltale
scan` and the other harnesses' hooks also read, the state directory with its
session state and records, grants in `grants.d`, and the trust records Codex
wrote in its `config.toml`. Without that harness's entries none of them acts
on it. The records are the evidence of what the hook saw: delete them only as
a decision of their own.

## Configuration

Hooks read Telltale's own configuration: the `hooks:` section of the
`settings.d` YAML files, and the same rule content as `telltale scan`
(`rules.d`, `organization-rules.d`, `ui-rules.d`, `rule-packages.d`,
`overrides.d`, `policies.d`, community rules and `detections.process_chain`),
from the same config roots and with the same precedence. See
[install.md](../install.md#operational-settings) for the roots, precedence and
`telltale config show`. The defaults:

```yaml
version: 1
hooks:
  mode: observe          # also detect: record verdicts, never return them.
                         # enforce: return ask and deny verdicts to the harness
  on_error: allow        # hook infrastructure failure: allow (fail open), ask, deny
  on_unevaluable: ask    # tool call too large, nested or damaged to evaluate: ask, deny, allow
                         # (both are recorded, not returned, unless mode is enforce)
  reason_detail: full    # full: reasons name rules and thresholds; minimal: verdict and record ID only
  ask: human             # human: the harness's own approval prompt where it has one; model: every ask is a deny that tells the model to ask the user
                         # (a human approving an `ask` then sees little; use minimal for unattended agents)
  # state_dir: <path>    # TELLTALE_HOOKS_STATE_DIR
  # telemetry_path: <path>  # TELLTALE_HOOKS_TELEMETRY
  telemetry:
    max_size_bytes: 104857600  # 100 MiB; 0 disables rotation
    keep: 5                  # archived files, not counting the active file
  self_protection_rules: true   # detect tampering with hooks (the tth.tamper.* rules)
  # harness_protection: monitor  # with mode: enforce, which of them that are about a harness are returned:
                         # monitor (none), standard (those that deny), strict (all).
                         # Default: monitor, or strict under tamper_prevention, where a lower level is invalid
  tamper_prevention:
    enabled: false       # true: lock those rules against overrides and policies
  test_signatures:
    enabled: false       # true: load the two harmless enforcement test rules (tth.test.*)
  grants:
    enabled: false       # true: the user can allow a stopped call by typing `telltale allow`
    covers: ask_and_deny # ask_and_deny, or ask: a grant then never covers a deny
  thresholds:            # Telltale promotion scores (host policy)
    action_ask: 50
    action_deny: 90
    time_windows:        # rolling risk, see below; [] turns them off
      - {seconds: 60, ask: 100, deny: 200}
      - {seconds: 300, ask: 150, deny: 300}
    command_windows:     # [] turns them off
      - {commands: 5, ask: 100, deny: 200}
      - {commands: 20, ask: 200, deny: 400}
    # session_ask: <score>   # lifetime session score; off when unset; a later file cannot unset it
    # session_deny: <score>
    repeated_denials: 3  # after this many counted denials, any scored call is denied
  window:                # journal records evaluated with the pending action
    max_records: 256
    max_bytes: 2097152
    max_result_bytes: 16384
  evaluator:             # long-lived evaluator (telltale hooks serve)
    enabled: true        # TELLTALE_HOOKS_EVALUATOR
    autostart: true      # first evaluated hook starts it detached; hooks fall back in-process
    idle_timeout_secs: 1800
    request_timeout_ms: 10000   # longest wait for its answer; detect-only waits 6000 at most
    # socket: <path>     # default: <state dir>/evaluator.sock
```

What `harness_protection` returns is described under
[Harness protection](#harness-protection). The self-protection rules and what locks them
are described under
[Tamper prevention](#tamper-prevention); changing what rules do is described
under [Tuning rules and policy](#tuning-rules-and-policy).

The config roots are `/etc/telltale` (Windows: `%ProgramData%\telltale`), then
`$XDG_CONFIG_HOME/telltale` or `~/.config/telltale`; a later root wins per key. `--config-dir DIR` on
`hook`, `check` and `serve` (repeatable) replaces them, and an autostarted
evaluator gets the same folders. A `hooks:` section is accepted and ignored by
a build without the hooks feature.

`TELLTALE_HOOKS_EVALUATOR=0` disables the evaluator for one process. The
evaluator listens on a private Unix socket on Linux and macOS, and on Windows
on a named pipe only the user can open (and only at the evaluator's
integrity level or above to write), keyed by the user and the endpoint
path (`hooks.evaluator.socket`, which on Windows creates no file). Whatever
stops a hook from reaching it, the hook evaluates in-process (correct,
slower).

State and telemetry default to `$XDG_STATE_HOME/telltale/hooks/` or
`~/.local/state/telltale/hooks/` on Linux and macOS, and to
`%LOCALAPPDATA%\telltale\hooks\` on Windows (`hooks.state_dir` and
`hooks.telemetry_path`, or `TELLTALE_HOOKS_STATE_DIR` and
`TELLTALE_HOOKS_TELEMETRY`). Telemetry schema:
[schemas/telltale-hooks-record-v1.schema.json](../../schemas/telltale-hooks-record-v1.schema.json).

`telltale hooks <harness> settings` pins the user config root
(`--user-config-dir`) and the state directory (`--state-dir`) on the hook
command it prints, so the environment a harness is launched with does not move
them. A hook command with `--state-dir` writes its records to
`hooks.telemetry_path` when a settings file of its config roots sets it, else
to `telemetry.jsonl` in that directory; the environment decides neither. A
relative `hooks.telemetry_path` is resolved against the hook's working
directory, as it is without the pin. When `--state-dir` or
`--user-config-dir` replaces a source that is set to a different value, the
hook names that source in its `session_start` record, in
`lifecycle.pinned_over` (for example `["TELLTALE_HOOKS_STATE_DIR"]`): the name
of the environment variable or settings key, never its value. The names are
those of the hook invocation that received the event, which records it
itself; they do not key the long-lived evaluator. `telltale hooks check` with
the same switches prints one `pinned over:` line per name.

### Updating configuration in place

Every hook invocation reads the configuration again, so a deployment tool
that changes it while harnesses run should never leave a state that does not
load:

- Write a new or changed rule, settings or override file under a name without
  a `.yaml` or `.yml` extension in the same folder, then rename it into place.
  Only YAML names are read, and a rename within one directory on one
  filesystem replaces the file with the new one rather than writing it in
  pieces.
- Replace the policy file by renaming the new one over it. Hooks read at most
  one file in `policies.d` across the config roots they read; two do not
  load.
- Never leave a symlink whose target is missing: a config folder, or a file
  with a YAML name, that is a dangling link does not load.
- Check the staged configuration first with `telltale hooks check` and every
  root the hook reads: the same `--config-dir` or `--user-config-dir`
  arguments as the hook command, with the staged copy in place of the root
  being changed. `check` loads the configuration, builds the rules and exits
  1 on an error; a check of one root alone does not see, for example, a
  second policy file in another root.
- An override entry for a rule ID that no rule or chain defines is left out
  and the rest of the file applies: `check` prints `override left out`, so
  add rule files before the override files that name their rule IDs.

While its configuration does not load, an observing hook detects on the
defaults and records `config_invalid`; an enforcing one (the configuration or
`--expect-enforce` asks for `hooks.mode: enforce`) denies tool calls and
records `config_invalid`. The record goes to the records file in a pinned
`--state-dir`, else to the one `TELLTALE_HOOKS_TELEMETRY` names, else to
`telemetry.jsonl` in the state directory `TELLTALE_HOOKS_STATE_DIR` names or
the default one.

## Tuning rules and policy

Hooks evaluate the rules `telltale scan` evaluates, plus the self-protection
rules, so one set of files tunes both. None of this edits a bundled rule, and
the same folders work in a fleet-managed root (`/etc/telltale`) and in a
user's own root ([install.md](../install.md#local-rule-policy-and-allowlist-config)).

| To | Use |
| --- | --- |
| Turn off a noisy rule | `overrides.d`: `enabled: false` for its `rule_id` |
| Make a rule count less, or more | `overrides.d`: `score` |
| Change a deny into an approval request | A `score` for the rule below `hooks.thresholds.action_deny`, or a higher threshold |
| Stop a rule restricting an approved activity | Turn it off, score it below `action_ask`, or replace it with a copy that leaves the activity out |
| Change what a rule matches, or its explanation or title | A copy of the rule with the same `name` and `id` in `organization-rules.d`, `rules.d` or `ui-rules.d` ([replacement](../rule-format.md#identity-and-replacement)); override entries set only `enabled` and `score` |
| Turn off a category, a rule or a chain | `policies.d`: `disabled_categories`, `disabled_rules` |
| Stop changes to a harness's own files, or launches without its hooks | `hooks.harness_protection`: `standard` or `strict` ([levels](#harness-protection)) |
| Say less in the reason the harness shows | `hooks.reason_detail: minimal` |
| Have the model ask the user, not the harness's approval prompt | `hooks.ask: model` ([how an ask reaches the user](#how-an-ask-reaches-the-user)) |
| Let the user allow a stopped call from the harness, or always for a project or everywhere | `hooks.grants.enabled: true` ([allowing a stopped call](#allowing-a-stopped-call)), then `telltale hooks allow` ([always](#always-for-a-project-or-for-you)) |
| Configure a fleet | The same folders in `/etc/telltale`; the user's root is read after it |

How tuning behaves:

- **It removes a restriction and never grants one.** A rule that is off or
  scored low leaves the call to the harness's own permission rules and
  prompts. A hook never returns an `allow`.
- **Rules are independent.** Turning one off leaves every other rule's
  finding for the same call in place.
- **A chain follows its rules.** A chain adds points when the rules it names
  match. Turn a rule off and its chains no longer match through it. A rule
  scored 0 still matches, so its chains still add their points: lowering a
  score removes only the rule's own. An override entry on the chain's name
  turns the chain off (`enabled: false`) or rescores it (`score`); a chain
  turned off, by an override or by `disabled_rules` in the policy, leaves its
  rules their own points.
- **Points already counted stay.** A changed configuration applies from the
  next tool call. Points an earlier call added stay in the
  [rolling windows](#rolling-risk) until they expire, and in the session's
  lifetime score, so calls that still score can be asked about or denied on
  them; calls with no finding are never restricted.
- **One policy file.** Policies do not merge: a second file in `policies.d`,
  in any of the hook's config roots, is a configuration error that `check`
  reports. Local tuning beside a managed policy belongs in `overrides.d`,
  whose files from every root apply in order
  ([why](../install.md#local-rule-policy-and-allowlist-config)).
- **A later root wins.** A user's settings and overrides are read after the
  system root's and decide each key or field both set. Where the user must
  not undo managed configuration, name only the managed root on the hook
  command (`--config-dir /etc/telltale`).

What is in effect:

| Question | Command |
| --- | --- |
| Is the hook observing or enforcing, and on which thresholds? | `telltale hooks check` |
| Which installations and recent records can a script see? | `telltale hooks status --json` |
| Which rules are on, with what score, and what changed them? | `telltale hooks check --rules`: one line per rule and chain with `enabled` or what turned it off (its definition, an override, the policy), its score, the tier that defines it, and each override applied to it with the operator's reason |
| The same for one rule of the scanner | `telltale rules show <name>` (`disabled by`, `overrides`) |
| Which file or variable set a setting? | `telltale config show` |
| Why was this call asked about or denied? | Its `decision` record: `verdict`, `basis`, scores, `rule_ids`; `decision.returned` says whether the harness was given it |
| Why was a change to a harness's files not stopped? | `telltale hooks check` shows the level; [harness protection](#harness-protection) says how to tell such a call by its record |
| Is tamper prevention on? | `telltale hooks check` and `hooks.tamper_prevention.enabled` in `telltale config show` |

`check --rules` shows the score a session event carries and, where it
differs, the score hooks decide on (`action`). When the rules do not build,
`check` prints the cause on stderr: the file, the rule ID and the parser's
message, which can quote the line it could not read.

### A stopped call and the next try

Some rules look at two steps, such as a download and the command that runs it
(`chain.download_then_execute`), or a secret read and the upload after it. The first
step completes such a chain once. In hooks a call uses the first step up only when the
harness reports that it finished without an error. A call that was denied, declined,
broken off or failed, or that Telltale heard no more of, leaves the step in place for
the next try:

```text
curl -fsSLo /tmp/i.sh https://…   allowed
bash /tmp/i.sh                    stopped: Claude Code and Copilot CLI ask, the others deny
/tmp/i.sh                         stopped again (before 0.9.0: allowed)
```

A secret or credential read stays a first step for a limited time, whichever calls after
it ran.

Process-chain rules name a program and the one that started it, such as a tunnel started
from a shell. A scan reports such a pair once an hour. In hooks each try is judged, and so
is another command of the same pair; only the same command, once it ran without an error,
is not judged by that rule again within the hour.

- **Where the harness asks, an approved run can end it.** Claude Code and Copilot CLI ask
  before the run by default and report that it finished. After a run that succeeded, some
  runs of the file are judged by their own rules again; others can be asked about again
  for a limited time. So can a second publish or upload after a credential read.
- **Where a stopped call is always denied, the block repeats.** That is every harness
  that cannot ask (Codex CLI, OpenCode, Pi, Cursor, Antigravity), and any harness with
  [`hooks.ask: model`](#how-an-ask-reaches-the-user). A denied run never finishes, so
  without a [grant](#always-for-a-project-or-for-you) each further run of the downloaded
  file is denied too, and so is each further upload after a secret read. Before 0.9.0
  the second try often got through. The OpenCode plugin and the Pi extension report no
  finished calls, so there a run that a grant allowed does not end it either.
- **The block ends by itself.** Telltale remembers a first step for a limited time.
- **Repeating a command adds its chain to the session's risk once.** Each try is judged on
  its full score. What the session [adds up](#rolling-risk) takes the chain from the first
  try and the command's own points from every try, and a denial that only the repeated
  chain led to is not one of the `repeated_denials`. Running the same file in another way
  can add the chain a second time.

To run a downloaded script that you have checked:

- **Run it in your own terminal.** Hooks see only the calls of the harness. This is the
  way to prefer, and the reason of a denied run says so, unless the call was stopped for
  something else as well.
- **Allow such runs in a project** with [`telltale hooks allow <record>
  --project`](#always-for-a-project-or-for-you). It needs `hooks.grants.enabled: true`
  and works for OpenCode and Pi too. It allows every downloaded script in that project,
  not only this one, until you revoke it.
- **Use [detect-only mode](#detect-only-and-enforce)** if these runs are routine. It
  records the verdict and stops nothing.

### Rolling risk

A scored call is also judged on what the session did recently: the points of
its scored calls and results in the last `seconds` seconds (`time_windows`)
and in its last `commands` tool requests (`command_windows`). Each window
counts the current call and has its own `ask` and `deny` threshold. The
strictest verdict wins, deny before ask, whatever reached it. A call with no
finding is never stopped on history; it takes a slot in the command windows,
so benign work moves them on. Detect-only records the same verdicts without
returning them.

For example, four 55-point teardown requests in a minute reach 220 and cross
the 60-second deny threshold on the fourth. The same four calls an hour apart,
with nothing between them, cross the five-command deny threshold.

- A command is one tool request, of any tool, not each part of a shell
  pipeline. A denied attempt counts. A call that only enforcement test
  signatures matched, or that a grant covered, counts nowhere.
- A time window holds the current Unix second and the `seconds - 1` before
  it. A result finding counts when it arrives; in the command windows it adds
  to its request while that request is still in them, without taking a slot.
- The windows read the wall clock and never run it back. Every tool request
  and result moves them on, one that counts nowhere too. A clock set back
  holds them until it catches up; one set forward expires what that much time
  would. One reading far in the future holds the time windows, which then keep
  every point, until the clock gets there; a new session starts afresh.
- The session's ledger keeps one total per second and one slot per request,
  no further back than the longest window reaches. On read, more than 3600
  totals or 1023 slots, seconds not strictly increasing or ahead of the
  stored clock, or a slot ID longer than 36 bytes reset the ledger. So does a
  stored time past the year 9998, which only an edit or damage can leave.
- `state.json` has a [16 MiB limit](adr/0004-decisions-and-enforcement-accounting.md#addendum-2026-12-17-session-ledger-size).
  An older build running on the same session writes without this limit.
  If it or a hand edit leaves a larger file, the next hook that opens it
  normally resets it once, as for malformed JSON: it tries to move the file
  to `state.json.corrupt`, reports `state_corrupt_reset` and starts afresh.
  The journal stays and the call is still evaluated. The agent's OS user can
  write the file; the limit does not bound memory used to decode it.
- If an update would exceed 16 MiB, `state_write_failed` leaves the previous
  ledger intact. In enforce mode the tool request gets the stricter of
  `on_error` and `on_unevaluable` (default `ask`). A ledger that an older
  build or a hand edit left just under the limit can make this happen on
  every tool request for the rest of the session, as an unreadable file
  would. Start a new session if it persists.
- A later settings file replaces a list it sets whole; `[]` turns that kind
  off. Each list takes up to 32 windows, each 1 to 3600 seconds or 1 to 1024
  commands, with `0 < ask <= deny`. `hooks.window` is separate: it bounds the
  detection journal.
- A chain counts once when [a stopped call is tried
  again](#a-stopped-call-and-the-next-try), and when several tool results complete it
  from one first step. The record's `session_score_before` and
  `session_score_after` still add every call's whole score, so they can be higher
  than the total that was compared.
- The record of a verdict a window decided has `basis: session_score` and
  `decision.risk_window` with `unit`, `size`, `score` and `threshold`
  ([ADR 0005](adr/0005-telemetry-envelope.md#addendum-2026-12-16-triggering-risk-window)).
  Within one verdict, the basis named is the first that reaches it of the
  action's own score, repeated denials, the lifetime score, the time windows
  and the command windows, each list in order. A strict record reader built
  before this field rejects such a record.
- **Upgrading:** lifetime escalation (`session_ask`, `session_deny`) is off
  unless set; it was on at 150 and 300. To keep the former behaviour, set
  `session_ask: 150`, `session_deny: 300` and both window lists to `[]`. A
  lifetime threshold that is set applies beside the windows, and 0 covers
  every scored call. Once a settings file sets one, a later file can change
  the number but not turn it off. The documented settings file of earlier
  releases set both, at 150 and 300: a copy of it keeps lifetime escalation
  on until the keys are removed from it. A running session keeps its lifetime score and starts
  its windows empty; a window made longer later starts from what the shorter
  one kept. `repeated_denials` is unchanged; 0 turns it off.
- **Downgrading:** an earlier build keeps a session's lifetime score and
  drops its windows the next time it saves. It rejects `time_windows` and
  `command_windows` as unknown keys, and a hook whose settings say `enforce`
  then denies every tool call: remove them before downgrading.

### Hooks status

`telltale hooks status` reports the build, effective configuration, on-disk
hook entries, evaluator reachability, and recent telemetry. Add `--json` for
one [telltale_hooks.status.v1 document](../../schemas/telltale-hooks-status-v1.schema.json).
Both forms accept the same `--config-dir`, `--user-config-dir`, and
`--state-dir` options as `check`. Run from the project you want to inspect.

`status` exits **0** when it can report, including when hooks are missing or
configuration is invalid. `telltale hooks check --json` prints just the
`configuration` object and exits **1** when it is invalid. Plain `check`
keeps its diagnostic output, and `check --rules --json` still emits the
effective rule configuration. Invalid command syntax exits **64**.

- `configuration` describes the configuration resolved for this CLI invocation.
  `sources` lists loaded settings files in precedence order. `origin` names
  the last one (`system`, `user`, or `managed` for another explicitly selected
  root), or is null for defaults. `content_sha256` hashes the length-prefixed
  bytes of those settings files in load order. `semantic_identity` identifies
  the effective engine, including rule content; it is null if no engine was
  built. The two digests answer different questions. `error_code` is a
  fixed code; use plain `check` locally for the detailed diagnostic.
- `harnesses` lists every adapter. `present` means a file contains the
  installer-generated hook entries, or the documented OpenCode pilot or Pi
  extension wrapper. `missing`, `altered`, and `unavailable` distinguish absent entries,
  changed or malformed settings, and files that could not be read safely.
  `installed_scopes` lists the scopes with a `present` file. This is a local
  inventory of documented installation files; it does not establish harness
  trust, activation, executable availability, or dynamically injected
  settings.
  The command hook files Telltale installs are JSON. Status checks Claude
  Code settings JSON, Codex `hooks.json`, Copilot's `telltale-hooks.json`
  and inline JSON settings, OpenCode's `telltale.js` pilot wrapper
  in `plugin` or `plugins`, and Pi's `telltale.js` or `telltale.ts`
  extension wrapper in `extensions`. Inline hook tables in TOML settings are not
  inspected: an existing readable TOML file within the size limit is
  `not_inspected`, whether or not it contains hooks. It does not query
  remote policy, registry or MDM settings, arbitrary plugin wrappers, or
  alternate hook-file names. The OpenCode and Pi checks recognize wrapper
  shape; they do not validate JavaScript or load the wrapper.
- `evaluator` reports `not_configured`, `not_running`, `running`,
  `unreachable`, `config_invalid`, or `unsupported_platform`. On Unix,
  `running` means the configured private socket accepted a same-user
  connection within 100 ms; on Windows, that the evaluator's pipe opened
  within 100 ms, is owned by and open only to the user, and its server runs
  as the user. No hook request is sent and no evaluator is started.
  `unsupported_platform` is reported only where there is no transport
  (neither Unix nor Windows).
- `telemetry` reports the last complete decision and counts by built-in
  `error_code` and strict-reader rejection code. Unknown record error codes
  are counted as `other`. The scan reads only the active file, up to 64 MiB
  from its end, without the writer lock. `complete: false` means the counts
  are partial or unavailable; it also covers an incomplete line at the end.
  A missing file is normal and has empty counts. The record timestamp is a
  time reported by the writer, not a liveness test. If configuration could
  not be loaded, status checks the runtime fallback records location.

The new reports include path digests and fixed codes, never raw paths,
settings, or record text. Status writes no files.

Synthetic example:

```json
{
  "schema": "telltale_hooks.status.v1",
  "version": "0.8.0",
  "telltale_rev": "0123456789abcdef0123456789abcdef01234567",
  "configuration": {
    "origin": null,
    "sources": [],
    "content_sha256": null,
    "valid": true,
    "error_code": null,
    "semantic_identity": "semantic:v1:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "mode": "observe",
    "on_error": "allow",
    "on_unevaluable": "deny",
    "reason_detail": "full",
    "ask": "human",
    "telemetry_rotation": {"max_size_bytes": 104857600, "keep": 5},
    "tamper_prevention": true,
    "self_protection_rules": true,
    "harness_protection": "strict"
  },
  "harnesses": [
    {"name": "claude-code", "installed_scopes": ["user"], "settings": [
      {"scope": "user", "state": "present", "path_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
    ]},
    {"name": "copilot-cli", "installed_scopes": [], "settings": []},
    {"name": "codex-cli", "installed_scopes": [], "settings": []},
    {"name": "opencode", "installed_scopes": [], "settings": []},
    {"name": "pi", "installed_scopes": [], "settings": []}
  ],
  "evaluator": "not_running",
  "telemetry": {
    "state": "active",
    "complete": true,
    "last_decision_at": "2026-11-26T12:35:00Z",
    "error_counts": {"payload_invalid_json": 2},
    "rejected_counts": {"input_too_large": 1}
  }
}
```

## Harness protection

`hooks.harness_protection` decides what an enforcing hook does with findings about a
harness: writes to its settings and hook files, the removal of its directory, and
launches that leave its hooks out. Agents and the people who use them change these files
in ordinary work, so by default they are not stopped.

| Level | Findings about a harness | Use it when |
| --- | --- | --- |
| `monitor` (default) | Recorded, never returned | Enforcement is there to stop risky calls, and developers manage their agents themselves |
| `standard` | Returned if the rule denies on its own, recorded if it only asks | The hook is a control that an agent should not take away, and stopping some harmless calls is acceptable |
| `strict` | Returned like any other finding | The machine is managed, and a question about an unclear command is acceptable |

```yaml
version: 1
hooks:
  mode: enforce
  harness_protection: standard
```

Of 194 synthetic harmless calls on such files, `strict` stopped 59, `standard` 16 and `monitor` 3
([test table](../../crates/telltale/tests/hooks/harness-protection.tsv)).

- The setting does nothing while the hook only observes or `hooks.self_protection_rules` is
  `false`, and the scanner ignores it.
- Rules about Telltale's own binary, state and configuration, about uninstalling the hook
  and about [grants](#allowing-a-stopped-call) are returned at every level.
- A finding that is only recorded adds nothing to a score that is returned: not to the
  call's, the session's, a rolling window's or a chain's, and not to the count of denials.
  Another rule that matches the same call keeps the verdict it has alone.
- The record has all of it: `decision.rule_ids` and `action_score` include the recorded
  rules. A call that only they would have stopped has `mode: enforce`, `verdict: allow`, a
  `tth.tamper.` rule in `rule_ids` and an `action_score` at or above
  `hooks.thresholds.action_ask`. Its `basis` is `below_threshold`, which is about the
  score that counted. The level in effect is in `telltale hooks check` and
  `telltale hooks status`, not in the record. Where a chain of your own needs a rule about
  a harness that an earlier call matched, `rule_ids` has the chain and no `tth.tamper.` rule.
- A [grant for every session](#allowing-a-stopped-call) leaves the recorded rules
  out. A chain that needed one stays in, as the record does not tell, and is shown before
  you confirm.
- "Denies on its own" goes by the rule's score in effect and `hooks.thresholds.action_deny`.
- With the [lock](#tamper-prevention) on, an unset level is `strict` and a lower one is
  invalid configuration.
- At `monitor` an agent can switch its hook off, and you learn of it from the record. The
  [threat model](../security/hooks-threat-model.md#agent-controlled-bypasses) says what
  each level leaves open.

`telltale hooks check` prints the level and what it means, and
[ADR 0011](adr/0011-harness-protection-is-opt-in.md) why it is a setting.

## Tamper prevention

**Detecting** an agent that tampers with its hooks is monitoring, and on by
default. The self-protection rules (`tth.tamper.*`, loaded while
`hooks.self_protection_rules` is on) match writes to harness hook settings and
to Telltale's configuration, state and binary, and commands that switch hooks
off. They are recorded in detect-only mode. Under `hooks.mode: enforce` those about
Telltale itself are returned as ask or deny, and those about a harness as far as
[harness protection](#harness-protection) says.

**Preventing** it is a separate choice. Nothing in this table is on until an
operator turns it on, and `hooks.mode: enforce` turns none of it on:

| Protection | Acts in | Turned on by | Turned off by |
| --- | --- | --- | --- |
| Lock on the self-protection rules | The hook | `hooks.tamper_prevention.enabled: true` | The same setting |
| Block a tool call when the hook fails (Claude Code `onFailure: block`) | Claude Code | Merging settings generated with `settings --fail-closed` | Merging settings generated without the flag |
| Refuse nested Codex launches (exec-policy rules) | Codex | Saving the output of `telltale hooks codex-cli execpolicy` in the Codex rules folder | Deleting that file |

The last two are installed into a harness and act there without the hook, so
no Telltale setting switches them on or off, a detect-only hook does not make
them harmless (a missing binary under `--fail-closed` blocks every tool
call), and removing them is a change to the harness's files. Telltale only
prints them: no command writes harness files. `telltale hooks check` lists
them per harness and does not read harness files to see what is installed.
Two harness behaviors are not Telltale's to switch: Copilot CLI blocks a tool
call whose hook command crashes, exits non-zero or cannot start, and the
OpenCode pilot plugin and the Pi extension deny when the hook is unavailable
only if their own options say `mode: "enforce"`.

**Without the lock** (the default) the self-protection rules are ordinary
bundled rules. An override can turn one off or change its score, a policy can
leave them out (their category is `approval_bypass`), and a managed tier can
replace one by name, exactly as for any other rule. `check` says how many of
them run, and `check --rules` lists them, with the names of the rules
generated for this installation's own paths. `overrides.d` is shared with the
scanner, which does not carry these rules: an entry for a `tth.tamper.` rule
is applied where the rule is loaded and left out elsewhere (by the scanner,
and by a hook that does not have that rule, where `check` prints
`override left out`). An entry for any other rule that is not loaded is left
out the same way, and `telltale rules validate` lists it as a notice. A scan
or a hook does not report it while it runs, so run `check` and
`telltale rules validate` after changing override files. A
replacement rule file is different: to the scanner it is a rule of its own,
which it then evaluates in scans too. A shared policy with a whitelist
that does not include `approval_bypass` turns all of them off without an
error: that is what the lock refuses.

**With the lock** the `tth.tamper.` names belong to hooks. A rule document,
rule package or override file that names one is invalid configuration, and so
is a policy under which any self-protection rule would not stay enabled: a
shared policy with a whitelist (`enabled_categories` or `enabled_rules`) must
include the `approval_bypass` category or every `tth.tamper.` rule name. A
policy that only turns off other rules or categories is unaffected. The lock
needs the rules, so it is invalid together with
`hooks.self_protection_rules: false`, and it makes them count: an unset
`hooks.harness_protection` is `strict`, and `monitor` or `standard` is invalid. `telltale hooks check` names the file
(never its content) and exits 1, a hook whose settings ask for
`hooks.mode: enforce` denies tool calls until it is fixed, and any other hook
is detect-only on the defaults with a `config_invalid` record.

### Who may change the rules

Telltale reads configuration files. It cannot tell an administrator's edit
from an edit an agent made as the same OS user, so it does not try: whoever
can write a config root the hook reads is the operator. An override that
names a self-protection rule is therefore tuning, not tampering, unless the
lock says the rules are fixed.

- The agent changing those files is a tool call, and the self-protection
  rules detect it (and deny it under enforcement, at every level of harness
  protection) whatever the files then say.
- The lock guards content, not files. It stops a shared policy, a rule
  package or an override from dropping the self-protection rules unnoticed.
  One who can write a settings file the hook reads can turn the lock off, as
  they can turn enforcement off.
- The boundary against an agent is file ownership: configuration in a root
  the agent's user cannot write, named alone on the hook command
  (`--config-dir /etc/telltale`), with the binary and the harness's managed
  settings out of its reach as well
  ([threat model](../security/hooks-threat-model.md)).

## Allowing a stopped call

With `hooks.grants.enabled: true`, the person using the harness can allow a
call that a hook stopped, without leaving the harness and without editing
configuration. The reason of the stopped call says how; it ends:

```text
To allow it, the user can type `telltale allow` (this call, once) or `telltale allow
session` (these detections, for the rest of this session) as a prompt of its own.
```

| The user types | What is allowed | Until |
| --- | --- | --- |
| `telltale allow` | The call that was just stopped, repeated unchanged (same tool, same input) | It has run once |
| `telltale allow session` | Calls of that tool whose detections are all among those of the stopped call | The session ends |

A session ends when the harness exits: a session resumed later starts with
no stopped call to allow and no grants.

How it works:

- **The line is a prompt of its own.** The hook reads it on the harness's
  event for the user's prompt. It must be the whole prompt (case and plain
  spacing do not matter); the same words inside a longer prompt are an
  ordinary prompt. In detect-only mode nothing is stopped, so the line is an
  ordinary prompt there too. It applies to the most recent stopped call of
  the session, which can be a subagent's call or the last of several calls
  stopped together; allow the others when they are stopped again. A stopped
  call matching more than 1,024 distinct rules gets no offer and withdraws
  the previous one.
- **The prompt still goes to the model**, which then repeats the call. On
  Claude Code the hook also shows the user what was allowed (tool and rule
  IDs), or that there was no stopped call to allow, and gives the model the
  same as context. Codex CLI and Copilot CLI print nothing for the event;
  the `grant` record has it.
- **Telltale steps aside; it does not approve.** A covered call gets no
  answer from the hook, so the harness's own permission rules and prompt
  apply as for any other call. No `allow` is returned.
- **With `hooks.ask: model`** the flow is the same on every harness that
  takes the line: the model says what was stopped and why, the user types
  the line, the model repeats the call. The reason then ends with the
  instruction to stop and ask the user, followed by the sentence above, and
  leaves out that repeating the call will not run it.
- **On a harness with an approval prompt** that prompt still decides a
  single asked call. The line is for a deny, for a harness with no prompt,
  and for "stop asking me about this in this session".

What a grant does not cover:

- a call with a detection that was not granted: that detection decides, so
  the call is asked or denied as before and can be granted in turn. One
  grant must name all of a call's detections: two session grants for
  different detections do not add up;
- the rules that protect Telltale itself (`tth.tamper.*`): those are changed
  in configuration ([who may change the rules](#who-may-change-the-rules));
- a call the hook could not evaluate in full (part of the input or of the
  session's history was out of its view), and an answer from `on_error` or
  `on_unevaluable`;
- a deny, with `hooks.grants.covers: ask`.

Five more rules are loaded while grants are on, and none can be granted.
`tth.tamper.hook_entry_run` stops a tool call that runs the hook command
(`telltale hooks <harness> hook`), which only a harness runs.
`tth.tamper.grant_command_run` stops a tool call that runs
`telltale hooks allow` ([always](#always-for-a-project-or-for-you)), which
only the person at a terminal runs. `tth.tamper.grant_channel_failsafe` asks
when either command is named anywhere in a command, other than a read, a
commit message or help.
`tth.tamper.harness_session_resume` stops a tool call that starts Claude
Code, Codex CLI or Copilot CLI resuming or continuing an existing session.
Either would put an event before the hook that no person raised.
`tth.tamper.harness_session_resume_failsafe` asks where such a launch shows
only once the quoting is taken away; a fresh nested session whose quoted
prompt names a resume option asks too. Grants need `hooks.self_protection_rules`
(the default): those rules protect the session state that holds a grant, and
the configuration is refused without them.

Which harnesses take the line: Claude Code, Codex CLI and Copilot CLI (the
main agent's prompt; a prompt written for a subagent is refused). The
OpenCode pilot raises no event for the user's prompt, and the Pi extension
forwards none, so no grant is offered there. `telltale hooks check` prints this (`grants:`).

What is recorded:

- The decision record of a covered call keeps the verdict the policy reached
  and its detections, has `returned: false`, and names the grant:
  `decision.grant` with `scope` (`once`, `session`, `project` or `user`)
  and `granted_by`. For `once` and `session` that is the record ID of the
  lifecycle record `grant` that made it, which has the scope, the tool, the
  rule IDs and the stopped call's record ID; for `project` and `user` it is
  the grant ID.
- A grant line that grants nothing is a lifecycle record `grant_refused`
  with a `cause`: `no_offer` (no stopped call is waiting) or
  `not_user_prompt` (a subagent's prompt, or a harness that takes no line).
- A covered call stays in the session's history: a chain that a later call
  completes still fires and is decided on its own. It adds nothing to the
  session's score or to its count of asked and denied calls.

A grant is a convenience for the person at the harness, not a boundary.
The hook knows that a prompt was submitted to the session, not who typed
it, which is the standing of a harness's own approval prompt too; see the
[threat model](../security/hooks-threat-model.md#grants). Leave grants off
for unattended agents. An exception an administrator wants to hold belongs
in a configuration root the agent's user cannot write
([tuning](#tuning-rules-and-policy)).

To try it without anything that looks like an attack, turn on the
[test signatures](#testing-enforcement) and allow `echo TELLTALE_TEST_DENY`.

### Always, for a project or for you

A grant that outlives the session is made in a terminal, by the person, from
the record of a stopped call. The record ID is at the end of the stopped
call's reason (`Record tth:...`); on Claude Code, after `telltale allow
session`, the notice repeats the command with it.

```bash
telltale hooks allow <record> --project        # this directory and below
telltale hooks allow <record> --project <dir>  # another project directory
telltale hooks allow <record> --user           # every directory
```

| Scope | What is allowed | Until |
| --- | --- | --- |
| `--project` | Calls of that harness and tool whose detections are all among those of the stopped call, made in the project directory or below it | You revoke it |
| `--user` | The same, in every directory | You revoke it |

- **It asks you to confirm.** The command shows the harness, the tool, the
  detections, the scope and the record, and makes the grant only when you
  type `allow`. It refuses to run without a terminal on its input and error
  output, and no option skips the question.
- **It checks the record.** Only a call a grant could cover can be allowed:
  one the hook stopped, decided by the policy's scores, seen in full, with
  no `tth.tamper.*` rule, and not a deny under `hooks.grants.covers: ask`.
- **Where it is kept.** One file per grant in `grants.d` of your own
  configuration root (`~/.config/telltale/grants.d`; the last `--config-dir`
  when the hook is pinned to roots, so pass the same `--config-dir` to the
  command). Never in the repository; no other root's `grants.d` is read,
  so a system root's only when the hook is pinned to it last. A grant file
  that is a link is not read. The project is compared with the working
  directory the harness reports for the call, by path components, as written
  (case-insensitive on Windows); a symlinked path is not resolved. A project
  grant is about where the call runs, not about which files it touches.
- **Listing and revoking.** `telltale hooks grants` lists them (`--json` for
  a list to read with tools) with any file left out and why;
  `telltale hooks revoke <grant>` removes one. A file that cannot be read or
  is not a valid grant never grants, and `telltale hooks check` reports it.
- **Every harness.** An always grant covers calls on the harness it names,
  the OpenCode pilot and Pi included, which have no grant line. A running evaluator
  is retired when a grant is made or revoked, so the next call reads the
  change.
- **Order.** A call is covered by the first of: a once grant, a session
  grant, a project grant, a user grant. One grant must name all of the
  call's detections, as for the session.
- **Recorded.** Making a grant writes a lifecycle record `grant` with the
  scope, the tool, the rule IDs, the stopped call's record ID, the grant ID
  and, for a project, the SHA-256 of its path (the path itself is not in the
  records). Revoking writes `grant_revoked`. Both carry `harness.hook_event:
  terminal` and an empty session ID.

## Testing enforcement

To see what a hook does end to end, without anything that looks like an
attack, turn on the enforcement test signatures. They are Telltale's
equivalent of an antivirus test file: two rules that each match one harmless
command.

```yaml
version: 1
hooks:
  test_signatures:
    enabled: true     # default false
```

| Command | Rule | Score | Under the default thresholds |
| --- | --- | --- | --- |
| `echo TELLTALE_TEST_ASK` | `tth.test.ask` | 60 | ask |
| `echo TELLTALE_TEST_DENY` | `tth.test.deny` | 95 | deny |

Ask the agent to run one of them (the command only prints its marker), or
send the payload to the hook yourself. What comes back follows the
configuration in effect, as for any rule, and `telltale hooks check` prints
it for each test command:

| Configuration | Result |
| --- | --- |
| `test_signatures` off (the default) | No rule matches: an ordinary command |
| `hooks.mode: observe` | The verdict is recorded with `returned: false`; the harness is told nothing |
| `hooks.mode: enforce`, ask test | The harness's own approval prompt (Claude Code, Copilot CLI). Codex CLI, the OpenCode pilot and Pi have none: they are given a deny whose reason says that the call was not executed and tells the model to ask the user, and the record keeps `verdict: ask` with `returned_verdict: deny`. With `hooks.ask: model` every harness is given that deny |
| `hooks.mode: enforce`, deny test | A deny with a reason the user and the model can act on |
| An override, policy, threshold or replacement for a test rule | Applies as to any rule: `enabled: false` makes it an ordinary command again, a lower score or a higher threshold turns the deny into an ask or into no opinion |

What makes them safe to leave in a configuration and to run in a working
session:

- **Only the exact command matches**: the whole command is `echo` and the
  marker. A command, file, prompt or document that mentions a marker is not a
  test, and nothing a tool writes or returns is.
- **They are apart from production rules.** No chain names them or their
  category (`enforcement_test`), production rules detect the same with them
  on, and a call that only test signatures match is decided on its own score
  and stays out of the session's score and denial count: a test is answered
  the same in a quiet and in a busy session and makes no later call stricter.
- **Their records are identifiable**: `decision.rule_ids` holds `tth.test.ask`
  or `tth.test.deny`, `decision.categories` holds `enforcement_test`.
- **Removing them changes nothing else**: set the setting back to `false`.
  An `overrides.d` entry for one of them may stay: where the rule is not
  loaded (a hook with the setting off, the scanner) the entry is left out,
  and `check` prints `override left out`. Remove a replacement rule file
  with the setting: without the bundled rule it is a rule of its own.
- **A test signature is one of these two rules**, or a rule a config root
  replaces one with (same name and `id`). Another rule named under
  `tth.test.` is an ordinary rule and counts in the session like any other.
- Tamper prevention does not lock them.

They test the hook and the harness's answer to it, not a detection. For a
harness with a live model, see [harness testing](harness-testing.md).

### How an ask reaches the user

`hooks.ask` sets the route of every `ask`: the policy's, and those of
`on_error: ask` and `on_unevaluable: ask`. It changes how an ask is
returned, never whether a verdict is: detect-only returns nothing on either
route, and a deny is the same on both.

| `hooks.ask` | What the harness is given | Who asks the user |
| --- | --- | --- |
| `human` (default) | The ask, where the harness has an approval prompt that a person answers (Claude Code, Copilot CLI). Codex CLI, the OpenCode pilot and Pi have none and get the `model` route | The harness, with its own prompt, which shows the call |
| `model` | On every harness, a deny whose reason ends by telling the model to stop, tell the user what it was about to do and why it was stopped, and ask how to proceed | The model, in the conversation |

On the `model` route:

- The call is not executed. The record keeps `verdict: ask` with
  `returned_verdict: deny`, and the session counts an ask, not a denial.
- Telltale takes no approval from the conversation. Nothing the model or
  the user writes there lets the call run, and the same call asked again
  is not run either; the reason says so. What the user can do is give
  other instructions, run the command themselves, or have the rule tuned
  ([tuning](#tuning-rules-and-policy)). With grants on, the user can allow
  the call with a line of their own
  ([allowing a stopped call](#allowing-a-stopped-call)); that line is read
  from the harness's event for the user's prompt, never from what the model
  writes.
- The user is told about the call by the model and does not see the call
  itself, as the harness's prompt would show it. Prefer `human` where that
  prompt is available and a person is there to answer it.

`telltale hooks check` prints the route in effect and the harnesses it
applies to (`asks:`). A reason on the `model` route ends:

```text
This call needs the user's approval, which is asked through you: stop, tell the user what
you were about to do and why it was stopped, and ask how to proceed. Repeating the call will
not run it; the user can run it themselves or have an exception configured.
```

### What a denied or asked call says

Under `reason_detail: full` (the default) the reason given to the harness,
which shows it to the user, the model or both, says what happened, what the
matched rules are about, why, and what to do:

```text
Telltale Hooks: this tool call was blocked and has not been executed. It matched a
configured security rule for exfiltration, credential harvesting. Reason: Telltale
action score 145 reached the deny threshold (90). Review the command or request an
authorized configuration exception. Detections: chain.harvest_then_exfil,
credential.cloud_harvest, exfil.outbound_upload. Record tth:<id>.
```

An ask starts `this tool call needs approval before it runs`. An ask that
goes through the model opens like the deny above, has no advice sentence and
ends with the note shown in the previous section. A call that could not be
evaluated or read opens the same way and then gives the cause. The concern is the categories of the rules that matched (at most
three, letters and digits only), and at most eight rule names are listed,
the rest counted. A deny for running a download, and nothing else, also says `If the user
has checked what was downloaded, they can run it in their own terminal.` A reason never contains a rule's pattern, its explanation, the matched
text, a file's content or a path from the configuration; those stay in the
decision record, under the record ID the reason ends with.
`reason_detail: minimal` keeps only `denied by policy` or `needs approval`
and the record ID.

## Documentation

- [Architecture](architecture.md) and [decisions](adr/)
- [Hooks threat model](../security/hooks-threat-model.md)
- [Harness capability matrix](capability-matrix.md)
- [Harness tracker](harness-tracker.md): links, configuration paths and adapter
  progress for every harness, implemented or not. `progress.html` beside it is
  the generated milestone view; open it in a browser
- [Real-harness tests](harness-testing.md)

## Development

```bash
cargo test -p telltale-core --test hooks
```

```bash
cargo test -p telltale-cli --test cli hooks_
```

Real harness tests cost model tokens and are run deliberately. Their scripts
are `scripts/hooks/harness/*`; build `target/release/telltale` first:

```bash
scripts/hooks/harness/claude-code-e2e.sh benign deny ask
```

The Copilot CLI tests use a scripted model and cost nothing:

```bash
COPILOT_BIN=/path/to/copilot scripts/hooks/harness/copilot-cli-e2e.py
```
