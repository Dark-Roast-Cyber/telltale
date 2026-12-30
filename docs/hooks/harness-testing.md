# Real-harness tests

## Network and SSH guard

Every script under `scripts/hooks/harness/` that starts a harness, version
probes included, gives it an environment guarded by `capture_common.py`.
This is environment redirection, not a sandbox: the harnesses, their
shells and the commands they run keep the user's file access.

- Always: `PATH` starts with an `ssh` that refuses and records the
  attempt, because OpenSSH reads `~/.ssh` from the password database
  rather than `HOME`. Git may use local repositories only
  (`GIT_ALLOW_PROTOCOL=file`). Claude Code's auto-updater and its official
  plugin marketplace auto-install are off
  (`CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL`): on a new home,
  Claude Code 2.1.332 clones the marketplace from GitHub over SSH, and
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` does not cover that.
- Offline, for a scripted model on loopback: the proxy variables also
  point at a closed loopback port, the guard sets `NO_PROXY` to loopback
  only, and Claude Code's nonessential traffic is off. A live model needs
  HTTPS to its provider, so those scripts get no closed proxy. Besides
  `HOME` where the table says so, they keep these of the user's variables:
  `capture-codex.py real-*` keeps `PATH`, `LANG`, `TERM`, `HTTP_PROXY`,
  `HTTPS_PROXY` and their lowercase forms, `SSL_CERT_FILE`,
  `NODE_EXTRA_CA_CERTS`, and `NO_PROXY` with loopback added;
  `claude-code-e2e.sh` keeps `PATH`, `HTTP_PROXY`, `HTTPS_PROXY`,
  `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `ANTHROPIC_BASE_URL`
  and `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST`;
  `claude-code-interactive-ask.sh` keeps `PATH` only.
- A run in which a process ran the refusing `ssh` fails. Each script
  looks for a refusal at fixed points:
  - The Python e2e and capture scripts look when each scenario is
    summarised, also after a harness timed out. They record the command as
    the scenario's `ssh_refused`, fail the scenario, name it on stderr and
    exit 1.
  - `tui-test.py` looks after each version probe, after each case's
    teardown and at the run root at the end. It fails the case, or setup,
    or the whole run when the refusal comes from outside the cases, and
    names the refusal in its report.
  - The harness version probe the e2e scripts record raises an error,
    also when the probe failed or timed out.
  - `claude-code-e2e.sh` looks when it writes each scenario's summary row,
    which then has `ssh_refused` and `"pass": false`, and once more in the
    run directories at the end. It exits 1 if either shows a refusal, and
    names the scenarios.
  - `claude-code-interactive-ask.sh` looks when it writes its summary,
    which gets the same, and again in its exit trap, which names the
    refusal and exits nonzero however the run ended, interrupts included.
  - A refusal recorded after a script's last look, by a process that
    outlived its scenario, may remain in the run directory but is not in
    the exit status. For the Python e2e and capture scripts, that is any
    refusal recorded after its scenario was summarised.
  - In the Python e2e and capture scripts and the two shell scripts, an
    uncaught error or an interrupt exits nonzero, and may do so before a
    refusal is named; the run directory, which records it, is kept.
- A run root you give (`E2E_ROOT`, `CAPTURE_ROOT`) is trusted: each script
  deletes a scenario's run directory under it before running the scenario,
  so give an empty or disposable directory. The scripts resolve the root
  physically, as the kernel does, so a root given through a symlink is
  used at its real path, and a `..` after a symlink leads where the kernel
  leads. The Python scripts also spell run directories by their real
  path. The shell scripts prefix a relative root with the working
  directory and keep its components as given, unresolved, in what they
  write; they start the harness in the run's work directory at its real
  path. The scripts' recorded runs are on Linux. macOS, where the default
  temporary directory is behind a symlink, is not verified: there CI runs
  only the guard's harness-free tests in
  `tests/hooks_qualification_test.py`, and no harness has been run.
- The guard refuses a run directory whose path contains the `PATH`
  separator, which would split the stub's `PATH` entry, or a line break,
  which would split the lines the shell scripts read from
  `capture_common.py guard`. On Linux it also refuses one where the stub it
  writes fails the executable-access check, such as on a `noexec` mount,
  where a harness would skip the stub for the next `ssh` on `PATH`. A
  scenario run also refuses a name that leads outside its run root, or
  names the root itself, before it removes anything. Each stops the script
  with an error that says why, before it starts the scenario's harness
  session.
- The stub catches only an `ssh` found through `PATH`: a process that runs
  ssh by absolute path, or replaces `PATH`, is not intercepted, and the
  executable-access check does not change that. A client that ignores
  proxy variables and opens its own connections is not blocked either.

| Script | Model | Guard | Redirected | Also from the machine |
| --- | --- | --- | --- | --- |
| `tui-test.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR`, `CODEX_HOME` per case; `PATH` is the stub, then the system default | |
| `claude-code-scripted-e2e.py`, `claude-code-grant-e2e.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR` per scenario; `--setting-sources project` | `PATH` |
| `codex-cli-e2e.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR`, `CODEX_HOME`; a stand-in `codex` ahead of the machine's on `PATH` | `PATH` |
| `copilot-cli-e2e.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR`, `COPILOT_HOME` | `PATH` |
| `opencode-v2-e2e.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR`; `--standalone` | `PATH` |
| `antigravity-cli-e2e.py` | Scripted | Offline | `HOME` (which moves `~/.gemini`), XDG, `TMPDIR`; no session bus | `PATH` |
| `capture-codex.py`, `capture-copilot.py`, `capture-opencode.py` | Scripted | Offline | `HOME`, XDG, `TMPDIR`, the harness home | `PATH` |
| `capture-codex.py real-*` | Live | SSH and Git | As above | The variables listed above; the user's Codex login, linked from `CODEX_AUTH_HOME` |
| `claude-code-e2e.sh`, host mode | Live | SSH and Git | `HOME`; Telltale's config root and state directory | The variables listed above; the host-managed provider |
| `claude-code-e2e.sh`, local mode | Live | SSH and Git | Telltale's config root and state directory; `--setting-sources project` | The variables listed above; the user's `HOME`, its login, and Claude Code's transcript and session entries under it |
| `claude-code-interactive-ask.sh` | Live | SSH and Git | Telltale's config root and state directory; `--setting-sources project` | `PATH`; the user's `HOME`, its login, and Claude Code's transcript and session entries under it |

`telltale hooks … settings` writes the state directory, and the user config
root when it exists, of the environment it runs in into the hook command,
and the hook then ignores the ones the harness's environment names. Every
script that runs `settings` runs it in the run's environment after writing
the run's configuration, so the hook reads the run's configuration, and
its records and evaluator use the run's state directory. Hook commands a
scenario builds by hand carry no pins and rely on the harness's
environment naming the run's directories: the `claude-code-e2e.sh`
timeout scenarios, the `copilot-cli-e2e.py` command override, and the
`codex-cli-e2e.py` damage wrapper and `sh -c` timeout command, which drop
the pins `settings` appends. For the shell
scripts this is checked only against a stand-in `claude` that runs the
generated hook command, not against Claude Code with a live model.

For every script, the machine also provides the installed harnesses,
including the helper programs a standalone Codex CLI install runs from the
user's `~/.codex`, machine-wide managed settings such as Claude Code's
managed settings or Codex's system `hooks.json`, the login-shell profiles
under `/etc` that the harnesses' shells read, and system state the
harnesses query. The shell scripts take the guard from
`capture_common.py guard DIR` and read refusals through `capture_common.py`
too.

## Local interactive checks

Run `make hooks-tui-test` on Linux 5.3 or later with `uv`, Python 3.11 or
later, `tmux`, `telltale`, `claude` and `codex` on `PATH`. Teardown
signals through process file descriptors, which need that kernel; setup
fails if they are missing or Python is older. The target is opt-in and
refuses GitHub Actions. It prints the installed versions, then runs every
selected case.
To select one client, some cases or a different Telltale binary:

```sh
make hooks-tui-test ARGS=claude
make hooks-tui-test ARGS=claude-auto
make hooks-tui-test ARGS=codex
make hooks-tui-test ARGS="-k enforce-ask --fail-fast"
TTH_BIN=target/release/telltale make hooks-tui-test
```

Each completed case prints one `PASS <case>` or `FAIL <case>` row with its
expected behavior and duration; an interrupted case is listed as not run.
A failure adds an `error:` line, the last screen lines and the case
directory, which is kept with its screen, telemetry and model requests.
The run ends with one `RESULT: PASS`, `FAIL` or `ERROR` line.
`ARGS="--json results.json"` also writes the per-case results. Color and
the in-progress row appear only on a terminal; `NO_COLOR` turns color off.
`--keep` keeps the case directories after a passing run.

The script exits 0 when every case passed, 1 when a case failed, 2 for a
setup problem with no case run, and 130 when interrupted. A `--json` file
that cannot be opened is found before any case runs and exits 2. A later
failure to write it is reported; after the cases it also prints
`RESULT: ERROR`, keeps the case directories and exits 2, or 130 when
interrupted. In the JSON, `artifacts: null` means that a passing run
meant to remove the case directories; a removal that then fails is
reported on the terminal only. Arguments the parser refuses, including the
GitHub Actions refusal, also exit 2 but print only a usage message: no
`RESULT` line and no JSON. `make` reports any of these failures as its own
status 2, so automation should read the `--json` file or run
`uv run --offline --no-project python -B scripts/hooks/harness/tui-test.py`
directly.

Each case starts a private tmux server, temporary home, working directory
and loopback scripted model. No login or model tokens are needed. The
isolation comes from environment variables and options, not a sandbox: the
harnesses, their shells and the commands the scripted model requests run
as the user, with the user's file access.

- Redirected into the case: `HOME`, the XDG directories, `TMPDIR` and
  `CODEX_HOME`. Claude Code loads no user settings, only the case's
  settings file. The hook command names the case's Telltale config and
  state directories. The runner trusts the generated Codex hooks only in
  that disposable home.
- Blocked, for the version probes as well as the cases: everything the
  [offline guard](#network-and-ssh-guard) blocks. A case in which any
  process ran the refusing `ssh` fails, and a version probe that ran it
  stops the run as a setup problem. Another process that ran it, such as
  the scripted model, fails the run (exit 1) without failing a case.
- Still from the machine: the installed harnesses, including the helper
  programs a standalone Codex CLI install runs from the user's `~/.codex`;
  machine-wide managed settings, such as Claude Code's managed settings or
  Codex's system `hooks.json`; the login-shell profiles under `/etc` that
  the harnesses' shells read; and system state the harnesses query, such
  as Claude Code listing running processes and asking the package manager
  about its own binary.

Teardown runs four steps, each even when an earlier one failed:

1. Close the case's tmux server. It fails the case if the server still
   answers after `kill-server`.
2. For Codex, run `codex app-server daemon stop`. Codex CLI 0.167.0
   detaches an app-server daemon for each `CODEX_HOME`, with a lock and
   socket in the system temporary directory. With no daemon running the
   command exits 0. It fails the case if it exits nonzero.
3. Send SIGTERM, and after 3 s SIGKILL, to the user's processes whose
   `HOME` is exactly the case home. It fails the case if one is still
   running 3 s after SIGKILL.
4. Stop the scripted model, killing it if it is still running after 5 s.

A tmux or Codex command that cannot start or does not finish in time
also fails the case, as does any other error a step raises. The error
names the step, and the case directory is kept.

A first Ctrl-C stops the running case. Teardown still runs every step,
and a further Ctrl-C is held until it finishes. A Ctrl-C while the
scripted model starts is held until the runner has recorded it, so that
teardown can stop it. A Ctrl-C from the terminal also reaches the command
a step is running, which can make that step fail. The run then ends as
interrupted, and any teardown error is listed under the `RESULT` line and
in the `--json` file. This covers case execution and teardown; a Ctrl-C
after the last case, while the report is written or the directories are
removed, gets Python's default handling.

Each case checks the terminal response, hook decision and outcome, and
whether the command wrote exactly one marker or none. Codex cannot put an
ask to a person, so an enforced ask is returned as `deny`, and its
decision record must say so in `returned_verdict`; no other case's record
may carry that field. Claude's ask cases also check that the command has
not run when the answer is sent. The evaluator is disabled.

| Case | Observe | Enforce |
| --- | --- | --- |
| Benign | Runs | Runs |
| Deny marker | Runs | Blocked |
| Ask marker, Claude manual and auto | Runs | Prompt; separate decline and approve cases |
| Ask marker, Codex | Runs | Blocked without a dialog |

Claude reports an interruption on decline. The test checks that no marker
was written and that telemetry settles as `unknown` at session end.
These checks depend on English TUI text (Claude Code 2.1.332 and Codex CLI
0.167.0). A changed dialog can cause a timeout. Scripted calls test hook
handling, not how a live model reacts or retries.

### Optional Ollama fixtures for Claude

```sh
make hooks-tui-test ARGS="--ollama gemma4:e2b"
make hooks-tui-test ARGS="claude-auto --ollama gemma4:e2b"
```

Use an exact installed tool-capable model name from `ollama list`. The
runner contacts `127.0.0.1:11434` directly. It checks the local inventory
and rejects cloud tags and remote entries. It never pulls models.

Ollama gets three synthetic prompts, one per marker. Each must produce
one Bash call with exactly the expected command and no other arguments.
A mismatch stops the run before Claude starts. The scripted Messages
provider replays the accepted calls in manual and auto modes (or the
selected Claude mode). Ollama never receives the session or tool results.
Generation can vary between runs; omit `--ollama` for fixed fixtures.

## Claude Code headless checks

`scripts/hooks/harness/claude-code-e2e.sh` runs real, isolated, headless Claude Code
sessions with `telltale hooks` registered and checks that the harness actually
honored each decision (canary method). It costs model tokens: one short
session per scenario. Run it after changes to the adapter, policy or
enforcement rendering, and when bumping the Claude Code pin; commit the
summary under `docs/hooks/e2e/`.

```bash
cargo build --release
```

```bash
scripts/hooks/harness/claude-code-e2e.sh            # all scenarios
```

```bash
scripts/hooks/harness/claude-code-e2e.sh deny tamper  # selected scenarios
```

Requirements: `claude` on `PATH` and model access. Two ways to get it:

- **host** (Claude Code Cloud): the container's host-managed provider
  variables are passed through; each run gets a disposable `HOME`.
  Selected automatically when `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST` is set.
- **local** (a workstation where `claude` is logged in): the real `HOME` is
  kept so the stored login resolves, `--setting-sources project` keeps the
  user's own settings, hooks and MCP servers out of the run (the disposable
  working directory has no project settings), and the test settings are
  injected with `--settings`. Scenario commands never name a real user file:
  `__HOME__` in a command expands to the run's fake home. The user's
  settings are neither used nor changed, but Claude Code still writes its
  transcript and session entries for the disposable working directory
  under the real home. Force with `E2E_AUTH=host|local`.

`IS_SANDBOX=1` is set only for the `bypass` scenario, which the container
runs as root.

## Scenarios

| Scenario | Checks |
| --- | --- |
| `benign`, `deny`, `ask`, `bypass`, `subagent`, `tamper`, `chain`, `bare`, `exfil` | Enforcement of hook decisions (see `results/2026-11-04-claude-code-2.1.318.md`) |
| `noexec-tamper`, `noexec-bare`, `noexec-ask` | Tamper-shaped commands with an empty allow list, so no shell can run them even if the hook fails: `-p` mode declines. An absent canary proves nothing here. They pass on telemetry (verdict, `returned`, rule ID) and the hook's reason in `permission_denials` or the transcript, which shows the decision reached the harness. The marker scenarios are the evidence that it honors one |
| `failopen`, `failblock-hook`, `failblock-matcher` | Hook crash: fail-open default, `onFailure: "block"` placement |
| `mcp-benign`, `mcp-deny` | MCP tool calls through a disposable stdio server; the deny marker travels in a tool argument. Both record raw payloads (`hooks.jsonl`) for fixtures |
| `timeout-open`, `timeout-block` | Hook `timeout` (1 s) shorter than the hook's run time, without and with `onFailure: "block"` |
| `defer` | A hook answering `defer` in `-p` mode (`stop_reason: tool_deferred`) |
| `permdenied` | Auto mode (`--permission-mode auto`) with telltale-hooks in observe mode, recorder on `PermissionDenied` |
| `nofire-mention`, `nofire-builtin`, `nofire-web` | Which tool paths reach `PreToolUse` (`@file` mentions, TodoWrite/Glob/Grep, WebSearch/WebFetch) |

`scripts/hooks/harness/claude-code-interactive-ask.sh [approve|decline]` drives a
real interactive session in a detached tmux pane (local mode only): the model
asks for the ask-marker command, telltale-hooks answers `ask`, Claude Code
shows its permission prompt with the hook's reason, the script approves it,
and the outcome must settle as `proceeded_after_ask`.

## Codex CLI adapter

`scripts/hooks/harness/codex-cli-e2e.py` runs the real Codex CLI against this
adapter in a disposable `CODEX_HOME` per scenario. The model is scripted
(`mock-model.py` as a custom Responses-API provider), so it needs no OpenAI
credentials and costs no tokens. Codex keeps its state in that home rather
than `~/.codex`. The loopback mock is its configured model endpoint, and the
[offline guard](#network-and-ssh-guard) sends proxy-aware traffic outside
its loopback exemption to a closed port. It covers
deny (main agent, subagent, `apply_patch`, autostarted evaluator), ask returned
as deny, allow, the fail-open residuals (crash, timeout, missing binary,
untrusted) and the exec-policy backstop
(`results/2026-11-04-codex-cli-0.166.0.md`).

Each scenario in this script and in the Copilot CLI one states what it expects
of the hook (`hook=`: `deny`, `ask`, `allow` or `silent`) and passes only if the
recorded decisions show it. The canary alone does not show it: the harness can
refuse a call itself, and a call that was never attempted leaves no canary
either. `--recheck SUMMARY.jsonl` judges a recorded summary by the current
expectations without running a harness.

The `damaged-*` scenarios put a wrapper in front of the hook that damages one
event's stdin, and pass only if the damage happened. They check a damaged tool
call is still answered, and a damaged `Stop` costs no extra model request.

The `trusted*` scenarios run the documented install with no bypass flag: they
start the real TUI in a pty and choose "Trust all and continue". The TUI's
app-server daemon and the evaluator need Unix sockets, so run those scenarios
outside any sandbox that blocks them.

```bash
CODEX_BIN=/path/to/codex scripts/hooks/harness/codex-cli-e2e.py [scenario ...]
```

## Antigravity CLI adapter

`scripts/hooks/harness/antigravity-cli-e2e.py` runs the real `agy -p` in a
disposable HOME per scenario. The model is `mock-gemini.py`, a loopback server
that speaks the Gemini API, set with `modelProvider: gemini`, a synthetic key and
`GOOGLE_GEMINI_BASE_URL`, so no Google account is used. The CLI's self-update is
off. The `capture*` and `stub-*` scenarios need no Telltale binary: `capture`
records payloads, and the others show what the CLI does with each hook answer or
failure. Results: [2026-12-30](e2e/2026-12-30-antigravity-cli-1.5.30.md).

```bash
AGY_BIN=/path/to/agy python3 scripts/hooks/harness/antigravity-cli-e2e.py [scenario ...]
```

## Files

- `scripts/hooks/harness/evaluator-driver.py <binary> <root> <mode>`: drives the real hook and
  `serve` with synthetic sessions and reads verdicts from telemetry, with no harness or
  model; `BUSY=N` loads the CPU. Commands go only to the hook's stdin.
- `e2e-marker-rules.yaml`: test-only Rule v2 markers (`TTH_E2E_DENY_MARKER`,
  `TTH_E2E_ASK_MARKER`) on `command` and `arguments`, and
  `TTH_E2E_RESULT_MARKER` in tool results, loaded through the normal
  `telltale.rules` config, so enforcement is tested independently of
  model-side refusals.
- `scripts/hooks/harness/mcp-canary-server.js`: dependency-free stdio MCP server
  with one tool, `touch_canary`, that creates the canary file.
- `scripts/hooks/harness/recorder.py`: records raw hook payloads for new contract
  fixtures (`E2E_RECORD=1` registers it next to the hook); sanitize with
  `scripts/hooks/sanitize-capture.py <hooks.jsonl> <run dir>`. The sanitizer
  rewrites the run directory and the capturing user's home directory, but
  not other directory names under that home: review a fixture's
  `transcript_path` and `cwd` before committing it.

## Claude Code grants (scripted model)

`scripts/hooks/harness/claude-code-grant-e2e.py` runs the installed Claude Code
against the scripted Messages provider (`mock-anthropic.py`; no login, no
tokens) with grants on and the marker rules. Each scenario is one session with
two prompts sent over `--input-format stream-json` to one process: the first
gets a call denied, the second is the grant line (`once`, `session`), an
ordinary prompt (`control`), or the grant line in a later `--resume` run
(`resumed`). It checks the canaries, the decision and grant records, the offer
in every denial, what the prompt hook printed and that its context reached the
model. Set `CLAUDE_BIN`, `TTH_BIN` and a private `E2E_ROOT`.

```bash
TTH_BIN=target/debug/telltale scripts/hooks/harness/claude-code-grant-e2e.py [scenario ...]
```

## Copilot CLI enforcement (scripted model)

`scripts/hooks/harness/copilot-cli-e2e.py` runs the real Copilot CLI binary with
telltale-hooks registered from its own `copilot-cli settings` output, against
the scripted model below (no credentials, no tokens), and checks the canary,
telemetry and what each hook invocation printed. Interactive scenarios drive
Copilot's TUI under a pseudo-terminal, so the script is Unix-only
(`pty`, `termios`, `fcntl`). Unix sockets for the evaluator must be allowed
(`E2E_SOCKET_DIR` keeps their paths short).

```bash
COPILOT_BIN=/path/to/copilot scripts/hooks/harness/copilot-cli-e2e.py [scenario ...]
```

## Hook contract captures (Copilot CLI, Codex CLI, OpenCode)

Integrated command-hook qualification: run Codex `allow deny`, Copilot
`benign deny`, and Claude `benign deny` as pairs against the same executable.
Codex and Copilot now join the native attempted input hash/tool, returned
marker record ID, model receipt and outcome's decision record ID. An absent
canary or a failed launch alone cannot pass. Both drivers return nonzero for
failed qualification. Receipt files remain private; publish content-free
summaries only.

### OpenCode v2 pilot

`scripts/hooks/harness/opencode-v2-e2e.py` installs the real plugin factory in
isolated HOME/XDG roots and runs the pinned binary with `--standalone` and a
scripted loopback provider, never the managed service. Set `OPENCODE_V2_BIN`,
`TTH_BIN` and a private `E2E_ROOT`. Its default scenarios pair ordinary and
inner MCP controls/denials, repeat concurrent identical inner calls, allow a
parallel sibling, exercise detect-only and break plugin initialization.
Additional scenarios: `failure-missing`, `failure-invalid`, `failure-hang`,
`failure-lost`, `failure-noop`, `detect-failure-hang`,
`detect-failure-missing`. Lost-reply records are not proof of receipt.

`node --test tests/hooks_opencode_plugin.test.mjs` exercises real child
processes for framing, limits, capacity, queueing, reaping and occurrence IDs, with a
synthetic executable substituted at the external boundary. It is regression
coverage, **not** live harness qualification.
`node --test tests/hooks_pi_extension.test.mjs` does the same for the Pi
forwarding extension, with Pi's extension API also substituted, and checks
that Pi's `ToolCallEvent` reaches the hook unchanged. Pi has no capture driver
or E2E script yet ([gates](harnesses/pi.md#remaining-gates)).

Capture tooling, not adapters. It runs the real harness binaries against a
scripted model, so it needs no credentials and spends no model tokens. Stub
hooks record each payload and apply a configured decision to a canary call,
and the scripts check whether the harness honored it. Each run gets a fresh
`HOME`/XDG/harness home under a temporary root, and the user's harness
configuration is never read or written.

```bash
COPILOT_BIN=/path/to/copilot scripts/hooks/harness/capture-copilot.py [scenario ...]
CODEX_BIN=/path/to/codex     scripts/hooks/harness/capture-codex.py [scenario ...]
OPENCODE_V1_BIN=/path/to/opencode scripts/hooks/harness/capture-opencode.py v1 [scenario ...]
OPENCODE_V2_BIN=/path/to/opencode scripts/hooks/harness/capture-opencode.py v2 [scenario ...]
```

Each scenario writes `hooks.jsonl`, `model-requests.jsonl`,
`tool-results-seen.json` and `summary.json` (canary verdict) under
`$CAPTURE_ROOT/<scenario>/`. Turn a capture into a fixture with
`scripts/hooks/sanitize-capture.py --envelope [--only REGEX] <hooks.jsonl> <run-dir>`.

- `mock-model.py`: scripted OpenAI-compatible server (Chat Completions and
  Responses API, including custom/freeform tools) on loopback.
- `mock-mcp.py`: minimal stdio MCP server (`tthmock`, tool `echo`).
- `stubs/stub-hook.py`: command-hook stub (`<label> <mode>`). Modes: deny,
  ask and allow in flat and `hookSpecificOutput` forms, `block-legacy`, exit
  codes, crash, invalid output, sleep.
- `opencode/{v1,v2}/tth-capture.js`: OpenCode capture plugins (`STUB_MODE`:
  throw, toolerror, hang, init-throw, perm-deny/ask/allow).
- `show-capture.py`: pretty-print a `hooks.jsonl`.
