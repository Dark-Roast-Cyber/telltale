# Session Sources

> **Website:** For approachable guides to session stores and agent traces, see [AgentArchaeology.ai/field-guide/session-stores](https://agentarchaeology.ai/field-guide/session-stores/) and [AgentArchaeology.ai/field-guide/agent-traces](https://agentarchaeology.ai/field-guide/agent-traces/).

Telltale source definitions live in the per-agent modules under
`crates/telltale-sources/src/sources/` and are collected by
`sources/registry.rs`, which preserves static client and install registration
order. Discovered sources are sorted separately for deterministic scans.
Acquisition dispatches those identities to source-owned native extraction.
This document records the current source-of-truth host path candidates used by
the scanner.

The traversal and root-resolution implementation lives in `telltale-discover`;
the existing discovery entry points in `telltale-sources` supply this same
supported-source registry. Broad tool inventory is independent: finding a tool
or retained data does not imply that Telltale can acquire or detect its activity.

Session-store discovery answers “where can Telltale acquire activity from?” It is
intentionally separate from installed-agent inventory, which answers “which
agent tools appear installed?” using metadata-only checks in
`crates/telltale-sources/src/install_inventory.rs` such as executables on `PATH`, package roots, VS
Code-style extension IDs, and globalStorage presence. On Windows, OpenCode
Desktop also has metadata-only executable probes under
`~/AppData/Local/Programs/ai.opencode.desktop/OpenCode.exe` (current
installers), the earlier `~/AppData/Local/Programs/@opencode-aidesktop/OpenCode.exe`,
and `~/AppData/Roaming/ai.opencode.desktop/cli/*/opencode-cli.exe`; these do not
require a PATH shim or Node installation. The Claude desktop app bundles
Claude Code at `~/AppData/Roaming/Claude/claude-code/<version>/<hash>/claude.exe`,
and the MSIX package `Claude_pzs8sxrjxfjjc` keeps it under
`~/AppData/Local/Claude-Data/claude_pzs8sxrjxfjjc/claude-code` (current builds)
or mirrors it under
`~/AppData/Local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude/claude-code`;
all are probed the same way (`claude-desktop`, and `claude-desktop-packaged` for
either MSIX location).
The Codex desktop app (the `OpenAI.Codex` package, which also ships the ChatGPT
app) unpacks its CLI to `~/AppData/Local/OpenAI/Codex/bin/<hash>/codex.exe`,
probed as `codex-desktop`. Its sessions are the ordinary `CODEX_HOME` rollouts
(`session_meta.payload.originator` is `Codex Desktop`), so no separate session
source is needed. On Windows, a `PATH` with an unbalanced `"` (such as
`C:\Program Files\dotnet"`) is split on `;` with quotes dropped, as shells do,
rather than letting the quote hide every later entry.
macOS and Linux desktop bundle locations are not probed until confirmed on a
real install. Install inventory runs on
a configurable cadence and never reads transcript/session contents.

Copilot inventory checks the `copilot` launcher on `PATH` (including Windows
launcher suffixes) and the `@github/copilot` package in the existing Node package
roots, alongside the retained VS Code extension evidence. These metadata-only
signals do not execute Copilot or establish session acquisition support.
The launcher name is ambiguous: [AWS Copilot CLI](https://aws.github.io/copilot-cli/docs/getting-started/install/)
also installs `copilot`. A launcher alone therefore reports `Partial` confidence
and `installed=false`; `@github/copilot` or GitHub extension evidence confirms the
inventory entry. Standalone GitHub Copilot CLI installs without that evidence also remain
`Partial`. Other agents' install-confidence rules are unchanged.

## Host Discovery Candidates

These are the host-side locations Telltale currently resolves when
`telltale scan --root .` uses host-style discovery instead of a checked-in fixture
tree. Registered `Home` and `DataHome` sources also resolve on
Windows through the platform-aware root helpers. Windows entries below remain
unvalidated unless a bounded live validation is explicitly recorded. A single
validated installation does not establish support for every client version or
installation layout.

These candidates document expected product behavior and the scanner paths Telltale
can resolve. They are not instructions to publish local session stores,
workstation-specific transcript paths, raw agent logs, credentials, or
deployment-specific SIEM paths. Public source-support claims should be backed
by synthetic fixtures and deterministic tests; live host validation records
should stay local-only, redacted, and summarized by client/source kind rather
than by exact private path or transcript content.

| Client | Source Kind | Linux candidate | macOS candidate | Windows candidate | Confidence | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Codex | `codex.sessions` | `$CODEX_HOME/sessions` or `~/.codex/sessions` | `$CODEX_HOME/sessions` or `~/.codex/sessions` | `%CODEX_HOME%\sessions` or `%USERPROFILE%\.codex\sessions` | Confirmed root; Windows bounded live validation (2026-10-14) | Codex CLI docs confirm `~/.codex/sessions`; Telltale also supports `archived_sessions` and `headless` under the same root. |
| Codex | `codex.archived_sessions` | `$CODEX_HOME/archived_sessions` or `~/.codex/archived_sessions` | `$CODEX_HOME/archived_sessions` or `~/.codex/archived_sessions` | `%CODEX_HOME%\archived_sessions` or `%USERPROFILE%\.codex\archived_sessions` | Confirmed root; Windows unvalidated | Same root model as `codex.sessions`. |
| Codex | `codex.headless_sessions` | `$CODEX_HOME/headless` or `~/.codex/headless` | `$CODEX_HOME/headless` or `~/.codex/headless` | `%CODEX_HOME%\headless` or `%USERPROFILE%\.codex\headless` | Confirmed root; Windows unvalidated | Same root model as `codex.sessions`. |
| Claude Code | `claude.projects` | `~/.claude/projects` | `~/.claude/projects` | `%USERPROFILE%\.claude\projects` | Candidate; Windows bounded live validation (desktop Code tab, 2026-10-14) | Claude docs confirm `~/.claude/` as the user root; Telltale resolves project JSONL sessions through the platform-aware home root. When `CLAUDE_CONFIG_DIR` is set in the scanner's environment, `$CLAUDE_CONFIG_DIR/projects` is searched as well; see [relocation variables](#relocation-variables). |
| Qwen CLI | `qwen.projects` | `~/.qwen/projects` | `~/.qwen/projects` | `%USERPROFILE%\.qwen\projects` | Candidate; Windows unvalidated | Telltale supports this path through the platform-aware home root; upstream and live Windows validation remain incomplete. `$QWEN_RUNTIME_DIR/projects` and `$QWEN_HOME/projects` are searched as well; see [relocation variables](#relocation-variables). |
| OpenClaw | `openclaw.agents` | `~/.openclaw/agents` | `~/.openclaw/agents` | `%USERPROFILE%\.openclaw\agents` | Existing JSONL fixtures only | Older JSONL transcripts (`*.jsonl*`) under this root, except files ending in `.zst` and `.jsonl.deleted.` or `.jsonl.reset.` names with a generation of 32 lowercase hexadecimal digits: those deletion, reset and cold-storage archives of agent-store rows are [not read](source-validation-matrix.md#openclaw-compatibility-boundary). Deletion and reset names without a generation are still selected. Since v2026.8.1 OpenClaw keeps transcripts in `openclaw.sqlite` instead. `$OPENCLAW_STATE_DIR/agents` and `$OPENCLAW_HOME/.openclaw/agents` are searched as well; see [relocation variables](#relocation-variables). |
| OpenClaw | `openclaw.sqlite` | `~/.openclaw/agents` | `~/.openclaw/agents` | `%USERPROFILE%\.openclaw\agents` | Synthetic v2026.10.2 cases; bounded live validation on macOS and Windows with v2026.12.1 | The default agent store, `<agentId>/agent/openclaw-agent.sqlite`, read-only and whole on each scan. Needs the `opencode-sqlite` build feature (on in the released CLI). Rows stored zstd-compressed are decoded under the 8 MiB record bound and read like text rows; see the [compatibility boundary](source-validation-matrix.md#openclaw-compatibility-boundary). Same relocation variables as `openclaw.agents`. |
| OpenCode | `opencode.sqlite` | XDG OpenCode data directory; exact `$OPENCODE_DB` when configured | XDG OpenCode data directory (`~/.local/share/opencode` by default, also below an explicit `--root`) plus retained `~/Library/Application Support/opencode/opencode.db`; exact `$OPENCODE_DB` | XDG OpenCode data directory plus retained Windows platform data and `~/.local/share` candidates; exact `%OPENCODE_DB%` | Default paths have prior bounded validation; relocation/channel discovery is synthetic-conformance tested | Direct-child channel databases are found with the default root and below an explicit one; only environment-resolved mode adds one configured file. See the OpenCode root rules below. Prior Desktop validation does not qualify these new paths or every version. |
| Pi | `pi.sessions` | `~/.pi/agent/sessions` | `~/.pi/agent/sessions` | `%USERPROFILE%\.pi\agent\sessions` | Candidate; Windows bounded live dry-run (2026-11-18) | Pi writes one JSONL file per session under a directory named for the working directory. `$PI_CODING_AGENT_SESSION_DIR` (files directly in it) and `$PI_CODING_AGENT_DIR/sessions` are searched as well; see [relocation variables](#relocation-variables). |
| Copilot | `copilot.session_events` | `~/.copilot/session-state` | `~/.copilot/session-state` | `%USERPROFILE%\.copilot\session-state` | Bounded live validation, CLI 1.0.117: Linux (2026-11-30) and macOS arm64 (2026-12-03), unauthenticated; Windows sessions unvalidated | Exact direct-child session directories containing `events.jsonl`; default `--root .` also checks `$COPILOT_HOME/session-state`; explicit roots ignore environment. |

## Relocation Variables

Some harnesses read an environment variable that moves their session store.
The source registry lists them, and `docs/catalog/sources.json` shows each
source's `relocations`:

| Source | Variable | Searched | `~` expanded |
| --- | --- | --- | --- |
| `claude.projects` | `CLAUDE_CONFIG_DIR` | `<value>/projects` | No |
| `openclaw.agents` | `OPENCLAW_STATE_DIR` | `<value>/agents` | Yes |
| `openclaw.agents` | `OPENCLAW_HOME` | `<value>/.openclaw/agents` | Yes |
| `openclaw.sqlite` | `OPENCLAW_STATE_DIR` | `<value>/agents` | Yes |
| `openclaw.sqlite` | `OPENCLAW_HOME` | `<value>/.openclaw/agents` | Yes |
| `qwen.projects` | `QWEN_RUNTIME_DIR` | `<value>/projects` | Yes |
| `qwen.projects` | `QWEN_HOME` | `<value>/projects` | Yes |
| `pi.sessions` | `PI_CODING_AGENT_SESSION_DIR` | `<value>` | Yes |
| `pi.sessions` | `PI_CODING_AGENT_DIR` | `<value>/sessions` | Yes |
| `copilot.session_events` | `COPILOT_HOME` | `<value>/session-state` | No |

- Only environment-resolved discovery (`--root .`, the default) reads them,
  and only from the **scanner process** environment. An explicit `--root` is
  searched as a home directory with the default layout; when a selected
  client's variable is set, the scan summary reports the
  `session_store_environment_ignored` diagnostic warning.
- The Windows installer's default scheduled task passes an explicit profile
  root. A task created with `-ScheduledDiscovery Environment` uses `--root .`,
  so its scanner process is the task process and it reads the variables Task
  Scheduler gives that process, not those of the installing shell; see the
  [Scheduled Task example](install.md#windows-scheduled-task-example).
- Relocation is additive. The default root stays searched, and every set
  variable is searched, even one the harness would rank below another,
  because sessions written before a change remain where they were.
- A value is used when it is absolute, or starts with `~`, `~/` or `~\` and
  the harness expands that to the home directory. A value that is still
  relative is ignored: the harness resolves it against its own working
  directory, which the scanner cannot know.
- Settings-file locations (Pi `sessionDir`, Qwen `runtimeOutputDir`, an
  OpenClaw per-agent `agentDir`), command-line flags and OpenClaw named
  profiles (`~/.openclaw-<profile>`) are not read.
- Bounded discovery and transcript reads do not treat a relocated root as an
  approved anchor: a link at or above it is refused.
- `CODEX_HOME` replaces the Codex root rather than adding one, and OpenCode's
  `OPENCODE_DB` and channel databases follow the OpenCode root rules below.

## Project Roots

Project roots scope project-level MCP configuration inventory. No session
source is project-local: the Copilot project process log (`logs/copilot`) is
no longer read, and a full scan only reports one found there as a
[retired format](#retired-formats). By default, Telltale uses `~/github` and `~/projects` if they
exist. To customize, operators can declare project roots in a YAML config file:

```yaml
projects:
  - name: my-project
    path: ~/github/my-project
```

Pass the config to scans:

```sh
telltale scan --once --root "$HOME" --project-config projects.yaml
```

Session sources are still discovered from `--root`.

The `TELLTALE_PROJECT_CONFIG` environment variable accepts a platform-native path
list when no `--project-config` flag is given. When neither is provided,
Telltale uses the default paths (`~/github` and `~/projects`). Repeat
`--project-config` when that is clearer or when scripts should avoid path-list
escaping rules.

## Fixture Behavior

- When `telltale scan --root` points at a checked-in fixture tree such as `tests/fixtures/session_stores`, Telltale does not use host-path resolution.
- A root is a fixture tree if it holds a flattened client path such as
  `codex/sessions` or a `.telltale-fixtures` file, **and** no session store where a
  harness keeps one below its home, such as `.claude/projects`. A store that is there
  always wins: the root is then read as a home, and what is in the flattened layout is
  not read. The summary has the `fixture_layout_not_read` warning, and a marker file
  without effect is named on stderr.
- The default `--root .` is always the user's profile, also when the current directory
  is a fixture tree. Name that tree by its path.
- A scan or watch that would write findings of a fixture tree to a log is refused
  without `--allow-fixtures`. The message names the file or folder that was found.
  Rename or remove it if the root is your home; otherwise use `--dry-run` or
  `--allow-fixtures`. `telltale status` says the same of your home under
  `fixture_layout`, with the attention reason `scan_root_taken_for_fixtures`.
- If the last real store of a running watch goes and the root is then a fixture tree,
  watch says on stderr that nothing is scanned, and goes on when a store is back.
- Fixture discovery still uses each source's `fixture_relative_path` directly.
- A standalone `opencode/opencode.db` does not identify fixtures: real data homes
  use that same layout. Mark an OpenCode-only synthetic root with an empty
  `.telltale-fixtures` file to retain the emitting-scan guard. Other flattened
  client fixture paths continue to identify the checked-in fixture trees.
- Platform-aware host-path resolution does not change fixture layout or fixture-path expectations.
- Public verification should prefer checked-in synthetic fixtures and commands that do not touch real agent stores, such as a dry-run fixture scan or focused acquisition/discovery tests.

## Host Root Rules

- `Home` sources resolve from `HOME` on Linux/macOS and `HOME` or `USERPROFILE` on Windows.
- `CodexHome` resolves from `CODEX_HOME` when set, otherwise `~/.codex`. Only
  the default `--root .` reads `CODEX_HOME`. Any other root is searched as a
  home directory, so Codex stores resolve to `<root>/.codex`.
- `DataHome` resolves to `XDG_DATA_HOME` or `~/.local/share` on Linux, `~/Library/Application Support` on macOS, and `LOCALAPPDATA`, then `APPDATA`, then `%USERPROFILE%\AppData\Local` on Windows.
- OpenCode environment-resolved host discovery (the default `--root .`) uses
  nonempty `XDG_DATA_HOME/opencode`, otherwise `~/.local/share/opencode`, on
  every platform. It retains the existing platform `opencode.db` candidates,
  including macOS Application Support and Windows AppData/`.local/share` paths.
  This follows the pinned CLI's [XDG roots](https://github.com/anomalyco/opencode/blob/bd15a6c20e7fc1af357e209f5627f184e644c40c/packages/util/src/global-roots.ts#L4-L19),
  without treating Desktop installation metadata as a storage contract.
- In those OpenCode data directories only, direct-child `opencode.db` and
  `opencode-<channel>.db` files are candidates. A channel is nonempty and contains
  only ASCII letters, digits, `.`, `_`, or `-`; the basename predicate is
  case-sensitive. Sidecars, extra extensions and nested files are not candidates.
  Environment-resolved discovery validates directory components before selecting
  defaults or channels and rejects symlinked `opencode.db` files, including
  dangling links. Best-effort skips rejected targets while retaining healthy
  candidates; watch registers only validated directories, never a linked default
  directory target. Explicit roots treat links differently, as described below.
  Native filesystem aliases can still be case-insensitive. The pinned
  [filename resolver](https://github.com/anomalyco/opencode/blob/bd15a6c20e7fc1af357e209f5627f184e644c40c/packages/cli/src/database-path.ts#L4-L13)
  sanitizes the baked build channel; setting runtime `OPENCODE_CHANNEL` does not
  change it. Discovery retains every matching store rather than guessing an
  active channel from the scanner's environment.
- `OPENCODE_DB` adds **one exact file**, with any basename. Absolute values are
  used directly; relative values resolve against the upstream XDG OpenCode data
  directory, not the scanner's working directory or macOS Application Support.
  `..` is normalized lexically and may select a file outside that directory;
  `~` is literal, not expanded. The configured file's parent is never enumerated
  for other databases. Empty values and exact `:memory:` add no persistent file
  (upstream's empty value names the data directory, not a default database).
  Existing path components must not be symlinks and the target must be a regular
  file when present. These are metadata checks, not an atomic filesystem snapshot.
  Bounded discovery retains explicit symlink/traversal errors and charges visited
  directory entries and configured-path components against its budget.
  Rejected roots are checked-discovery errors, not successful empty listings.
  The CLI reports its first error and uses the existing best-effort fallback,
  which can retain healthy/default sources; bounded discovery returns no partial
  listing on failure.
- Scan, watch and bounded discovery share these candidates. Watch subscribes to
  OpenCode directories nonrecursively unless another selected source requires
  recursion there, maps an arbitrary configured filename's WAL to its main file,
  and ignores its reader-generated SHM/journal changes. Watch re-checks SQLite
  stores briefly after a change, so a commit that becomes visible after its
  write event is read without waiting for the next change; the re-check reads
  only the leading wal-index header bytes of the SHM file, scans the store again
  only if its shared-memory header changed, and that scan can consume an
  iteration. State, JSONL and outbox
  paths must still be outside watched source directories.
  For a parent used solely by an arbitrary override, unrelated sibling events
  are ignored as well. Other selected source roots keep their own coverage.
  Notification filtering compares native path names without filesystem lookups.
  macOS's native notification backend can miss writes to an already-open SQLite
  WAL ([upstream limitation](https://github.com/notify-rs/notify/issues/613)); a
  native experiment observed no raw event for a second committed insert until
  writer close. JSONL session files that stay open have the same gap and
  [their own sampling](install.md#session-files-kept-open-on-macos-and-windows).
  On macOS and Windows, watch therefore samples metadata for already-indexed
  `opencode.sqlite` main files and their `-wal` files: up to 64 pairs per second,
  round-robin. Large indexes take proportionally longer for a complete pass.
  Initial indexing and requested scans capture the relevant baselines before
  acquisition, never after it, so commits arriving during a scan remain changes.
  File identity, length and nanosecond modification time are compared; content is
  never read for sampling. Linked path components and nonregular leaves are rejected.
  This adds no directory enumeration, new discovery path, SHM/journal sampling or
  scan for unchanged samples of already-indexed stores. Native events still discover new stores, and metadata
  changes use the same targeted-scan, debounce and minimum-interval rules.
  A store that only the scan itself finds gets one conservative extra scan because
  a post-scan baseline could hide a concurrent commit; that scan can consume an
  iteration. One found before the scan has its baseline taken first and gets none.
  Explicit-root aliases with symlinked components remain outside this metadata
  fallback, even where legacy discovery accepts their coordinates. Use a real,
  non-symlinked path for open-WAL monitoring; no-follow checks are not relaxed.
  [Native macOS synthetic validation](https://github.com/Dark-Roast-Cyber/telltale/actions/runs/39770819492)
  at `cf64c1d` passed open-writer commits, same-size WAL reuse, SHM/sibling exclusion,
  and the original nonrecursive-watch regression. This is not live-host qualification;
  metadata sampling is not a promise to detect writes that deliberately preserve
  all compared metadata.
- A non-`.` explicit `--root` ignores `OPENCODE_DB`. On every platform it
  looks in `<root>/.local/share/opencode` for `opencode.db` and the channel
  names above, so `--root "$HOME"` finds the stores the default root finds
  there. In any other platform `DataHome` below the root and in
  `<root>/opencode` it matches exactly `opencode.db`. Scan and watch follow a
  link to any of these directories or to `opencode.db`, but look for channel
  names only when `<root>/.local/share/opencode` is reached without a link.
  Bounded discovery refuses such links as an error. Ordinary checked discovery
  also fails, and the CLI falls back to best effort, when that directory cannot
  be listed. Bounded discovery counts every entry in it, matching or not, so a
  very full directory can exceed any allowed limit, as for the default root.
  If links make several of these locations one file, each stays a source, except
  that channel names, and on macOS `<root>/.local/share/opencode/opencode.db`,
  add none for a file another location already names. Hard links are not
  recognized. Fixture
  layout is unchanged. Relocation is additive: the scanner may not share the
  harness's environment, and older default stores remain useful. The variable
  must be available to the **scanner process**; the checked-in system service
  uses a non-`.` root, so merely adding the variable to its environment does not
  enable relocation. No service configuration or live validation is implied.
  When a non-`.` root leaves `CODEX_HOME`, an `OPENCODE_DB` other than
  `:memory:`, or a relocation variable unused for a selected client, the scan summary reports the
  stdout-only `session_store_environment_ignored` diagnostic warning. It never
  includes the value.

## Reading One Transcript

`telltale investigate transcript` prints one page of redacted records from one
session source. It is read-only.

```sh
telltale investigate transcript --source <session file> --client claude --source-id claude.projects
telltale investigate transcript --root <approved root> --session <session id>
```

Records are JSON lines on stdout. A status line on stderr says whether the page
is complete or names the continuation (`--after-ordinal N --after-key K`);
`--json` prints one page document with `has_more`, `next_after_ordinal`, and
`next_after_record_key` instead. A page can be empty and still name a
continuation (`--after-ordinal N` alone) when the part of the store one read
covers holds no matching record, for example before `--since`; follow it to
reach later records. Records imported from another session are included in
order with `"imported": true`. A user message the harness wrote itself has
`"injected": "marked"`, or `"text_form"` when only its text looks like it (see
[text the harness wrote](embedding.md#session-records)). Tool results are left out unless
`--include-tool-results` is given. One that is a user message with command output in it
has `"output_in_user_message": true`, and words the user typed can be in its text. Tool calls include the call's arguments,
which for a write or patch tool hold the file body or patch text. A JSONL or
log source is read whole for every page, so memory follows the source's size
(at most `--max-source-bytes`, 128 MiB by default). A failed read exits 1 with its closed code,
such as `non_regular_source`, `source_limit_exceeded`, or
`session_record_cursor_changed`.

With `--root`, the source is opened under the root's trust anchors and links
are refused. Without `--source`, discovery under the root picks the one source
that holds records of `--session` for the selected content. A source that
cannot be read does not stop the search: if one other source matches, it is
printed and a warning on stderr names the client, source ID and code of what
could not be read; without a match, the command fails with that code.
Options, limits, and the privacy
boundary are those of the
[embedding API](embedding.md#session-records).

## Claude Cowork (Experimental)

The Claude desktop app runs Claude Code for its Cowork sessions, each with a
configuration directory of its own. `claude_cowork.projects` is the source of
their transcripts. It is read only
[on opt-in](install.md#experimental-clients):

```sh
telltale scan --once --dry-run --experimental-client claude_cowork
```

**Only sessions that run on the computer can be read.** A session in Anthropic's
cloud leaves no transcript in the store that Telltale reads, even when it was started
in the desktop app, and Telltale reports nothing about it. Where a session runs
depends on the plan:

| Plan | Where new Cowork sessions run |
| --- | --- |
| Pro, Max, Ultra | In the cloud [since 2026-10-06](https://support.claude.com/en/articles/15520349-use-claude-cowork-on-web-desktop-and-mobile), with no setting to change it. Sessions started on the computer before that stay on the computer. |
| Team, Enterprise | In the cloud or on the computer, by the organization's setting [Run Cowork in the cloud](https://support.claude.com/en/articles/13455879-use-claude-cowork-on-team-and-enterprise-plans): on by default for Team, off for Enterprise. |

A task given to the macOS app 20.12914.0 on 2026-12-31 ran in the cloud and left no
transcript in the store.

**No transcript that Cowork wrote has been read yet.** The locations, the tools
and the copying below were read from the app (20.10192.1 for macOS). That the
records are those of Claude Code follows from it running Claude Code. Tested are
synthetic stores of that shape. The Windows locations are named in the macOS build and
were never seen on Windows. Where the
[Linux app, a beta](https://support.claude.com/en/articles/13455879-use-claude-cowork-on-team-and-enterprise-plans),
keeps its sessions was not checked.

| Platform | Directory of the app's data |
| --- | --- |
| macOS | `~/Library/Application Support/Claude` |
| Windows | `%APPDATA%\Claude` |
| Windows | `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc` and `%LOCALAPPDATA%\Claude-Data` |
| Windows | `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude` |

Below it, `local-agent-mode-sessions/<account>/<organization>/<session>/` holds one
session, or `.../agent/<session>/` one that the app started for another.

- **What is read:** every `*.jsonl` below `.claude/projects` of a session, by the
  [Claude Code reader](#source-adapter-notes): transcripts and those of subagents. The
  user's files in `outputs` and `uploads` are not sources, nor is a
  `.claude/projects` in them. `audit.jsonl` repeats the messages and is not read.
- **Where commands run:** the app runs Claude Code on the host or in its virtual
  machine. The transcripts are on the host in both cases. On the host, the app turns
  `Bash` and `WebFetch` off and serves `mcp__workspace__bash` and
  `mcp__workspace__web_fetch`, which run in the virtual machine. For this client
  alone Telltale reads those two as built-in shell and fetch tools. An event
  does not say which machine a command ran on.
- **Branched sessions** start with a copy of the parent's records. A file is of the
  session that names it (`<session>.jsonl`, or `<session>/subagents/` for a
  subagent). A record of another session in it is quarantined
  (`foreign_session_record`) and not evaluated: the parent's own transcript is.
  If that transcript is gone, these records are listed and evaluated nowhere.
  - A chain that starts before the branch point and ends after it is not detected: the
    copied part is left out of the branch, and the parent's transcript does not hold the
    rest.
  - If Cowork gives a branch's new records the parent's ID, they are listed and not
    evaluated either. This is unverified: the app's code does not settle which ID they
    get.
- **A moved store on Windows:** every directory in the table is searched. If the app
  leaves the old store behind when it moves to another, its sessions may be reported
  twice.
- **Not covered:** deployments with a third-party model provider, which keep their
  data in `Claude-3p`; MCP server configuration; and sessions in the cloud.
- **Hooks:** Cowork does not load the hooks in `~/.claude/settings.json`, so
  `telltale hooks claude-code` installed for a user does not check its calls.
  Whether hooks in managed settings or a plugin reach it is not proven.

## Cursor (Experimental)

`cursor.agent_transcripts` is the source of the transcripts that Cursor's agent
writes, in the desktop app and in the `cursor-agent` CLI. It is read only
[on opt-in](install.md#experimental-clients):

```sh
telltale scan --once --dry-run --experimental-client cursor
```

The format was read in the code of `cursor-agent` 2026.08.04-aaa8809 for Linux and
in the shape of one transcript it wrote. That the desktop app writes the same files
is a third-party report. Telltale was tested with synthetic transcripts only. The
vendor renamed Cursor to Grok Build on 2026-11-30; the newer `grok` CLI has a store
of its own and is not covered.

| What | Location below `~/.cursor`, or below `$CURSOR_DATA_DIR` |
| --- | --- |
| A conversation | `projects/<workspace>/agent-transcripts/<id>/<id>.jsonl` |
| Its subagents | `projects/<workspace>/agent-transcripts/<id>/subagents/<id>.jsonl` |

On Windows, `%USERPROFILE%\.cursor` is inferred. `CURSOR_DATA_DIR` is searched in
addition to the default, and a `~` in it is not expanded.

- **The session is the ID in the path**, a UUID: a transcript names it nowhere. It is
  the `conversation_id` that Cursor's [hooks](hooks/harnesses/cursor.md) send. A
  subagent has its own session, and the event does not name its parent. If the same ID is
  in two directories, different calls can have the same observation ID; both are still
  reported. A transcript in any
  other place, also the older `agent-transcripts/<id>.jsonl`, has no session: it is
  not evaluated and is reported as a failed source.
- **A transcript is a partial record.** It has no tool results, times, call IDs,
  models or working directory. So Telltale cannot say whether a call ran, and finds
  no process chain. Cursor puts a note in the place of a message over 5 MB.
- **Tools:** `Shell` and `Read` were seen in a transcript. The argument names of
  `Write`, `StrReplace`, `Delete`, `Grep`, `Glob`, `ApplyPatch`, `Task` and the
  calls to MCP tools are third-party reports. If one is wrong, that call's path or
  text is missed.
- **Rewrites:** Cursor writes the file again when a conversation goes on. What was
  reported stays silent and a new call is reported. If a line before a reported call
  was added or removed, the session is reported once more, because without an ID or
  a time a moved call could be a new one.
- **MCP servers:** with the opt-in, `~/.cursor/mcp.json` and `.cursor/mcp.json` in a
  workspace are part of the [MCP inventory](mcp-tool-inventory.md). They have limits of
  their own, so they take nothing from the files of other clients.
- **Not read:** the CLI's `store.db` and the desktop app's `state.vscdb`, which hold the
  same conversations.

## Google Antigravity (Experimental)

`antigravity.cli_transcripts` and `antigravity.app_transcripts` are the sources of the
transcripts that the Antigravity CLI (`agy`) and the desktop app write. They are read
only [on opt-in](install.md#experimental-clients):

```sh
telltale scan --once --dry-run --experimental-client antigravity
```

The vendor documents no transcript format. It was read from stores and scripted runs of
CLI 1.5.26 and 1.5.30 on Linux. Of the app there was one conversation (2.33.0), which
held shell calls only. macOS and Windows are untested.

| What | Location |
| --- | --- |
| CLI | `~/.gemini/antigravity-cli/brain/<conversation>/.system_generated/logs/transcript_full.jsonl` |
| Desktop app | `~/.gemini/antigravity/brain/<conversation>/.system_generated/logs/transcript_full.jsonl` |

No environment variable moves the store. Undocumented launch flags can, and a moved
store is not found.

- **The session is the ID in the path**, a UUID: no record names it. It is the
  `conversationId` that Antigravity's [hooks](hooks/harnesses/antigravity.md) send. A
  directory with any other name gives a session named `unusable-session-` and a hash of
  the path, and each of its records is listed as `unusable_session_id`.
- **A result has no call ID.** Telltale adds the name of the tool to a result from its
  place, only while the results follow their calls without a break, and marks the name as
  derived. It does not link the two in any other way.
- **A step is known by its conversation and its number.** One with a number that an
  earlier step has is known by its line and listed as `unusable_record_id`.
- **Subagents** are conversations of their own. The transcript does not name the parent,
  and the task a subagent gets is not taken for a user's message. Hooks do report a
  subagent under the parent's conversation, so the two do not share a session.
- **Exit codes:** a field in CLI 1.5.30. In 1.5.26 the code is only in the text of the
  result and is not read out of it.
- **Counted, not evaluated:** messages of the harness to the model and summaries of
  earlier steps. Reasoning is not kept.
- **A step the reader cannot account for** is listed as `unusable_content`: a call without
  arguments, an empty model response, or one without calls that holds a list or an object
  under a key that is not known.
- **MCP calls** through `call_mcp_tool` are read as the tool they reach,
  `mcp_<server>_<tool>`, with that tool's arguments. They are not attributed to a
  configured server.
- **Not known:** what `/fork` and `/rewind` write. A fork that copies earlier steps
  would report them again under its own session.
- **MCP servers:** with the opt-in, `~/.gemini/config/mcp_config.json` is part of the
  [MCP inventory](mcp-tool-inventory.md).
- **Not read:** the IDE extension's store, the conversation databases, the shorter
  `transcript.jsonl` and the `chunks/` beside the full transcript, which repeat it.

## Agents Inside OpenShell (Experimental)

[OpenShell](https://github.com/NVIDIA/OpenShell) runs other agents in a
sandbox. An agent there keeps its usual session store in the sandbox's home
directory, and Telltale can scan a copy of it.

This section was read from OpenShell v0.1.7 source and documentation. It has
not been run against a live sandbox. Tested is only the scan of a copied home,
with synthetic Claude and Codex stores.

Not covered: there is no `openshell` client, and Telltale does not read
OpenShell's own policy log. That log records network and policy decisions and
names no agent session or tool call, so no Telltale rule could evaluate it.

Use one directory per sandbox, here for a sandbox named `demo`, and copy the
session stores into the places they have below a home:

```sh
mkdir -p -m 700 "$HOME/sandboxes/demo"
openshell sandbox download demo .claude/projects "$HOME/sandboxes/demo/.claude/projects"
openshell sandbox download demo .codex/sessions "$HOME/sandboxes/demo/.codex/sessions"
telltale scan --once --root "$HOME/sandboxes/demo" \
  --state-path "$HOME/sandboxes/demo-state.json" \
  --log-path "$HOME/sandboxes/demo-events.jsonl"
```

Leave out the stores of agents the sandbox does not have. Relative sandbox
paths start at the sandbox's working directory, which is normally also its
`HOME` (`/sandbox` unless the image sets another). `sandbox exec --workdir`
changes `HOME` for that command, so an agent started that way keeps its store
there. Only paths inside the working directory can be downloaded.

- **One `--root` per sandbox, at a fixed path.** The directory above the
  sandboxes is not a home, and a scan of it finds nothing. Download to the same
  path each time: a store's path is part of its identity, so a copy at another
  path is reported again.
- **Events do not name the sandbox.** They look like events of the scanning
  host. A log path per sandbox, as above, keeps them apart; a shipper has to be
  told of each.
- **Session directories only.** Do not download all of `.claude`, `.codex` or
  `.local/share/opencode`: agent homes can hold credentials. Transcripts can
  hold secrets too, so keep the copy private.
- **Download before you stop or delete the sandbox.** A stopped sandbox
  transfers no files, and a deleted one has none. After the sandbox's main
  process ends, a download works only while its supervisor stays connected.
- **OpenCode, untested:** after OpenCode has exited, download
  `.local/share/opencode/opencode.db`, and `opencode.db-wal` and
  `opencode.db-shm` where they exist, one file at a time to the same place
  below the root. First delete all three from an earlier download: an old
  `-wal` beside a newer database does not belong to it. A copy made while
  OpenCode writes may be inconsistent.

For hooks in a sandbox, see
[hooks inside OpenShell](hooks/README.md#inside-openshell-experimental).

## Retired Formats

A retired format is a harness storage format Telltale recognizes but no
longer reads. It has no reader and no source identity. Recognition uses
metadata only, and finding one is a coverage limitation, not a source
failure:

- The scan summary lists each artifact under
  `source_processing.unsupported_formats` and adds the
  `unsupported_harness_format` warning (`coverage_limitation`) on every full
  scan while the artifact exists. Targeted watch scans do not search for
  Copilot artifacts. Watch reports an OpenCode store whenever it looks for new
  sources. A
  selected source skipped this way makes `selected_source_coverage`
  `partial`; a Copilot artifact, which is no selected source, does not. The
  Copilot search stops after 64 files per format and reports `truncated`,
  so its count is then a lower bound. It is not in `failures` and emits no
  `scanner_error`. It never changes the exit status, including under
  `--fail-on-source-errors`. Cursors and baselines do not change, and the
  other sources scan normally.
- One `operational_alert` with `alert_type=unsupported_harness_format` marks
  each (client, format) episode, and `telltale status` lists it as an
  attention reason. Every `health` event a scan writes while the format is
  present, including a heartbeat, is followed by the alert again, so the
  attention reason stays current. See
  [scan diagnostics](telemetry-output.md#scan-diagnostics) for the summary keys and
  when the episode ends.
- The report gives the file's last modification time, which does not show
  that the harness was used.

| Client | Format code | Recognized when |
| --- | --- | --- |
| OpenCode | `opencode_message_part` | An `opencode.sqlite` store has `message` and `part` tables, each with `id`, `session_id` and `data` columns, and no object (table, view, index or trigger) named `session_v2` or `session_message` in any case. Only the schema catalog is queried. |
| GitHub Copilot | `copilot_process_log` | A full scan finds a `*.log` file directly in `logs/copilot` under a [project root](#project-roots), or up to two workspace levels below one, skipping hidden and linked directories. The file is matched by name and never opened. It is an older artifact, not an install: current Copilot CLI sessions are read from `copilot.session_events` whether or not one exists. |

For OpenCode, anything ambiguous stays `unsupported_source_schema`, including one v2 table,
a v2 name used as a view or in another case, or missing older columns. A
store with both generations is read through its v2 tables, and nothing is
reported. A store altered to look like the older format hides any current
sessions in it. The report covers that case: it repeats on every full scan and
alerts once per episode, so the store's presence is never silent. A store
that scanner state shows was already read in the current format (it holds a
`session_message` or `session_part` cursor for that store; an older `part`
cursor does not count) is not trusted to be retired: it fails as `unsupported_source_schema`
on every scan, with a `scanner_error`, an entry in `failures` and exit 3 under
`--fail-on-source-errors`, and stderr says that it now matches the retired
format. `telltale cursor reset` for that store discards the cursor, after
which the store is reported as a retired format again.

## Linux Operational Notes

Linux-specific live validation should use bounded, redacted excerpts and
fixture-equivalent scans whenever possible. Host-specific shipper setup should
be reviewed before publication or reuse in another environment.

## Source Adapter Notes

Session records are JSON that a harness mostly writes from JavaScript, whose text
is UTF-16. Text that was cut by length can end or start with half of a character,
written as an escape such as `\ud83d` alone, which strict JSON readers refuse. For
a line or stored entry that does not decode, and for the arguments of a Codex call,
each such half is read as U+FFFD, and the record is evaluated and not listed. In a
member name, or in the value of a member whose name ends in `id` or `ids`, the code
of the half stands between two U+FFFD, so that two names stay two. An ID that holds
U+FFFD is unusable: the record is listed and its calls are evaluated. Nothing is
joined by such a call ID, and by such a session ID only records that state the same
one. A hook journal is read strictly, and any other damage leaves the line out as before.

### Copilot CLI sources

`copilot.session_events` reads the exact direct-child layout
`<home>/.copilot/session-state/<session-id>/events.jsonl`. With `--root .`,
discovery also checks `session-state` under an absolute `COPILOT_HOME`; an
explicit root ignores relocation variables. Deeper directories and other
filenames are not candidates. The first `session.start` record supplies the
session ID and supported event schema version (`1`).
Telltale no longer reads the historical project-local process log
(`copilot.process_log`); see the qualification gap below. A full scan reports
`logs/copilot/*.log` under project roots as the
[retired format](#retired-formats) `copilot_process_log` without opening it.

The adapter maps main-agent user and assistant content and assistant
`toolRequests`. Matching `tool.execution_complete` records correlate by native
call ID. A `tool.execution_start` is checked against its request's tool name
and otherwise ignored; a start that names another tool, or no known request,
is quarantined, and a mismatch leaves that call's later completion unlinked.
Reported status and text are kept, but denial is not evidence of execution.
A failed call's text is its `error.message`, read when it has no result
content.
`bash` and `powershell` take their command in `command`. For a tool that no
table lists, an MCP tool and a call without a name, the text under `command`,
otherwise under `cmd`, is evaluated as the command; the tool still counts as of
no known kind. Text that a call sends to a running shell is not evaluated as a
command.
MCP calls with both upstream names use `mcp__<server>__<tool>`. UserContext
and ToolCall are Supported; ToolExecution is Unknown. Child-agent work in the
same file is identified by envelope `agentId`. Its evidence-bearing records
are quarantined, not acquired; its bookkeeping records, like the main agent's,
are counted and ignored.

Accounting covers main-agent requests only. An assistant event holding
several requests counts once as a tool-call record, and each request counts
as a call in the per-call total that MCP usage attribution uses. A rejected
request is quarantined without dropping the event's other requests; a request
with replaced values still counts as a call but adds no tool usage. A
child-agent event counts as an `other` record, and its requests are not
counted as calls. Known
bookkeeping is ignored; unknown or unsupported records are quarantined.
`hook.start` and `hook.end`, which Copilot writes for every hook it runs, are
bookkeeping when they have the shape of its bundled event schema. Their input
and output can repeat a call or its result and are never read. Reads
are whole-source, using the shared JSONL reader for session records and bounded
investigation. Workspace coordinates, PID, shell exit code, and structured
or detailed results are not mapped. System and reasoning text are ignored.
The native `permission.requested` and `permission.completed` events are
quarantined; a denied tool result alone does not reconstruct approvals.
Each read rebuilds call associations in file order. A request without a
completion remains a request. A malformed JSON line is quarantined by itself;
a last line that Copilot is still writing is read by a later scan. Same-file resume was verified; forked and synced history were not.

### Copilot CLI qualification gap

Copilot CLI v1.0.101's [pinned changelog](https://github.com/github/copilot-cli/blob/84a2bd392a397e3dafaa9a1212b2964c3bd694bc/changelog.md#L1585)
and [official configuration-directory reference](https://github.com/github/docs/blob/92991ed6d17c5023f52e324ee70d36fe7c36dd7d/content/copilot/reference/copilot-cli-reference/cli-config-dir-reference.md#L345-L388)
confirm `~/.copilot/logs/process-{timestamp}-{pid}.log`, with `COPILOT_HOME`
replacing `~/.copilot`. The [pinned README](https://github.com/github/copilot-cli/blob/84a2bd392a397e3dafaa9a1212b2964c3bd694bc/README.md#installation)
also establishes the launcher and package names used by install inventory.

The existing adapter requires workspace initialization and accumulated-output
arrays; a documented directory does not establish that record format. Static
inspection of the official [v1.0.96 Linux runtime archive](https://github.com/github/copilot-cli/releases/download/v1.0.96/github-copilot-1.0.96-linux-x64.tgz)
(`SHA256 e6c9513e7dcff38e424c247a8ae7b5b8a283e93973b77eb31fba9ef769f1c95b`)
defines the named `default` log level as `info` in `cli-main.js`'s logging help,
but does not establish the adapter's `Accumulated output items` format when the
CLI is invoked without logging flags.
That was a static assessment of the historical v1.0.96 runtime.

Telltale therefore reads no Copilot process log. Home and relocated process
logs were never discovered, and the reader of the historical project-local
format (`copilot.process_log`) was retired; its identity is now unsupported.
Both synthetic [upstream cases](../tests/upstream_formats/cases/copilot/) are
`out_of_scope`: they stage a synthetic log in the historical format at the
documented paths, not an upstream-generated transcript, and record that it is
not selected.

Bounded Linux harness capture used official Copilot CLI 1.0.117
([release](https://github.com/github/copilot-cli/releases/tag/v1.0.117)):
an isolated default home with Ollama `qwen3.8:27b`, and relocated homes with
an offline scripted provider. The CLI generated successful and failed calls,
allowed and denied harmless shell calls, a local MCP echo, a freeform
`apply_patch` request, child-agent events and same-file `--resume` events.
These runs did not use GitHub authentication. Default process logs lacked the old workspace
initialization and accumulated-output records, so modern process logs remain
unsupported. Sampled SQLite schema version 11 had sessions, turns, FTS and
usage tables, but no tool lifecycle rows in `forge_trajectory_events`; it
remains unsupported.

A bounded native macOS arm64 run of the same CLI version used local Ollama
without GitHub authentication, against an isolated default home and an
absolute relocated `COPILOT_HOME`. Both homes were discovered and acquired as
`copilot.session_events` with no parse errors or quarantined units, a `view`
call appeared in activity, and same-file `--resume` was read. An explicit
`--root` ignored the relocated home, as designed. Native discovery, source,
catalog, upstream-format and CLI test slices passed on that host. Genuine
Windows sessions and authenticated sessions on any platform remain
unvalidated.

Codex adapter notes:

- JSONL entries include `session_meta`, `turn_context`, and event payloads.
- `session_meta.payload.source == "exec"` marks headless sessions.
- `session_meta.payload.model_provider` and `agent_nickname` can identify provider and agent.
- A forked thread's rollout starts with `history_base` (`thread_id`,
  `end_ordinal_exclusive`, `end_byte_offset`) and its ordinals continue from
  `end_ordinal_exclusive`. The parent history stays in the parent's rollout
  and is not read again.
- A paginated subagent rollout that copies its parent's model context has
  its own `session_meta` at ordinal 0, the copied parent records next, and
  its own history from `subagent_history_start_ordinal`. The copied records
  are not interpreted or attributed to the subagent; each is quarantined
  (`foreign_thread_item`), and the parent's rollout is the one evaluated. The
  boundary is end-exclusive: it must be at least 1 and at most one past the
  file's final ordinal. A file may end exactly at its last copied record, and
  a boundary of 1 is an empty prefix, valid even when the file holds only its
  `session_meta`. A larger boundary means the copied prefix was not fully
  written, which is reported as `missing_records` at the end of the file. The
  whole source fails when the boundary is no such number or stands together with
  `history_base`. A later `session_meta` of the subagent's own history that states
  either of the two is left out by itself as `unreadable_record`.
- Bookkeeping records are skipped: `token_usage_record`, `compacted`,
  `turn_context`, `world_state`, lifecycle and reasoning `event_msg` payloads
  (including `thread_settings_applied` and `turn_aborted`),
  `raw_response_completed` events that carry Guardian attribution (the only
  form Codex writes: a Guardian classifier response's token usage), the
  `additional_tools` tool declarations Codex places before a request and the
  `configuration_update` reasoning effort it places in history (another shape
  of any of these three is quarantined by itself), and completed
  `Reasoning`, `ContextCompaction`, `EnteredReviewMode` and
  `ExitedReviewMode` items.
- Codex writes one `input_text` part for each text input of a user turn,
  however many there are. A text-only message with more parts than a
  canonical message holds (64) keeps its text as one part: its parts in
  order joined by newlines, empty parts included, which is the text message
  selectors such as `message.user_text` read from separate parts, under the
  same message text budgets. A message with any other part kind keeps the
  part limit.
- A `local_shell_call`, the Responses API's own shell tool, maps to a requested
  Tool observation named `local_shell` with its `call_id`: the reported action
  as arguments, also as JSON text, and its argv as a shell-quoted command. Its
  `function_call_output` is the result. It is one call beside a completed
  command with the same id. A value over its bound beside the argv, such as a
  large `env`, is replaced and reported and leaves the command read. Two `env`
  names that are one once normalized are listed, each with its value, and a
  `call_id` that is no usable id is left out of the call and its output. Both are
  reported as damage, as are words of the argv that are no text; the command is
  still read. An action of another type or without a command, a call that is not
  a direct `response_item`, and one that names another `thread_id` are
  quarantined by themselves. `tool_search_call` and `tool_search_output` stay quarantined.
- Code-mode `exec` and freeform `apply_patch` string inputs get the
  authored-text budget. An all-text `custom_tool_call_output` array is joined
  into one direct result, and a completed command's `aggregated_output` is the
  direct result with `exit_code` as `tool.exit_code`.
- Completed `FileChange` maps to one reported Tool result with bounded structured
  patch evidence and a parsed, field-labeled searchable result, not a file-state
  or execution claim. The result keeps Codex's changes keyed by path; when a
  path is too long for an object key, two paths are equal once Unicode
  normalized, or there are more than the 32 members an object holds, the
  changes are listed instead, each naming its `path`. So a long Windows path
  keeps its patch, a record with colliding paths keeps both changes instead
  of failing the source, and a record keeps up to the 64 items a list holds;
  past that the list is replaced and reported. A path or patch over the
  4096-byte string bound is still replaced and reported, and the searchable
  result is left out where it would exceed that bound.
- A completed item's record holds the ID of the rollout's root session
  (`session.root_id`). Where a rollout holds more than is kept of it, a record
  without room for all of its values goes without that ID.
- `multi_tool_use.parallel` holds a list of calls as JSON. Each is read as the call of
  the tool it names: its command, patch, paths and URL. Of a tool that Telltale does not
  know, such as an MCP server's, a `cmd` or `command` is read. The call itself counts as
  one call and no shell.
- A code-mode script (`exec`) is JavaScript, not shell input, and is never run or
  evaluated. Read of it are the commands of the shell tools and the patches of
  `apply_patch` that it calls as members of `tools` (`tools.<name>(…)`, also with
  `tools?.` or `tools["<name>"]`), where each is written out as one string or as a list of
  them. Not read is
  a command that the script puts together, takes from a variable or a template with
  values, or writes in brackets, one in an object that something is spread into after
  it, and a call under another name, as of a tool taken out of `tools`. The command of a
  script that writes out exactly one is evaluated as a direct call's is; of several,
  each is evaluated by itself. The script tool still counts as no shell. A script whose
  brackets or strings do not close is evaluated as text. One without `tools.` that may run
  a command it does not write out is evaluated as text too, without its comments, beside
  the commands it does write out.
- Completed `McpToolCall` maps to a reported Tool result whose call id is
  the item id. It is named `mcp__<server>__<tool>`, the name Codex gives MCP
  tools in hooks, and is never read as a built-in tool. It carries the
  reported arguments, the text content as the direct result (structured
  content when there is no content), `isError` and the terminal status. It is
  the only record of an MCP call a code-mode script makes. When no record
  of the same call is in the rollout, before or after the item, the item is
  the call's request as well: a requested Tool observation with that name and
  call id and the arguments, also as JSON text as a direct call's are, and no
  status or result; the item's result then does not repeat the arguments, also for a call that failed or that the user rejected,
  which Codex reports as `failed`. The call then counts as one tool call and
  one result. The same call means the same id, server, tool and arguments, as
  Codex names them, also where it ends a name with a hash or cuts it, and
  parses them
  ([arguments](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/core/src/mcp_tool_call.rs#L146-L167)).
  An item that agrees with a call under its id only in the arguments, or only
  in the tool, is a request of its own that counts with that call: a hook can
  replace a call's arguments before it runs, and only the item then holds what
  ran. An item that agrees in neither is another call. The timeline links
  nothing under an id with several requests. A repeated item of one call adds
  no request. For a direct call, Codex
  returns the structured content to the model in place of the content,
  unless a content item is encrypted
  ([models](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/protocol/src/models.rs#L2414-L2449)),
  so the call's own output carries it. When the content is not empty, the
  item maps to a second Tool result: the structured content, serialized,
  with the same name, call id and status and no arguments, under its own
  result bound, so the first result keeps its content as before. There is no
  second result when the content is an exact searchable repeat: a text block
  or embedded text resource still read in the first result is the serialized
  structured content or repeats it as JSON (other text with a `\u` or `\/`
  escape, outside escaped backslashes, is no repeat). Nor is there one when the
  model's own function call for the item appears earlier in the rollout; a
  script's nested call has an id of its own (`exec-` and a fresh UUID). As for a web search item, only
  the records before the item decide about this second result.
- A completed `Extension` item of kind `web.search` is what Codex writes for a
  standalone web search, under the id of the `web.run` call that made it
  ([tool](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/ext/web-search/src/tool.rs#L135-L192)). It is handled by what the
  same rollout holds:
  - When the model's own `web.run` function call with that call id appears
    earlier in the rollout and the item's action is what Codex reports of it
    ([action](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/ext/web-search/src/tool.rs#L219-L264)),
    the item repeats it: the call is the request, and the call's own output, when the rollout holds it, is its result. The item
    is checked and counted as a native record but not projected, and it is
    not quarantined. Codex writes the call before the tool runs
    ([dispatch](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/core/src/stream_events_utils.rs#L346-L357)), so the call
    precedes its item. Only the records before the item decide, using the
    call's own `call_id` and the item's own `id`; the output does not matter.
    Appending to a rollout therefore never changes an earlier item's
    decision, and an item whose call appears only after it stays projected.
    A call has one item. A further item under its id, or one of another
    search, is projected as below but reports no call id. So does a completed
    command under the id of a call that asked for another one.
  - Otherwise the item is the only record of the search. This is the case for
    a search a code-mode script makes: `web.run` is also a nested script tool
    ([exposure](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/ext/web-search/src/tool.rs#L80-L82),
    [meaning](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/tools/src/tool_executor.rs#L51-L56)), the nested call gets
    its own id ([delegate](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/core/src/tools/code_mode/delegate.rs#L323)), and
    the rollout holds the script call but no `web.run` call. The item maps to
    one Tool result named `web_search` whose call id is the item id, with no
    matching request. Its closed action (`search`, `openPage`, `findInPage`
    or `other`) is the reported arguments, with the same searchable view as a
    hosted search; a URL in the action is recorded as reported, not as a
    request Codex is known to have made. Its results are opaque content from
    the search service: they are kept as a structured result, and their
    strings, each under its member name, are the searchable result. They are
    never taken as a command, a URL, a path or a message. The item reports no
    status and is also written for a failed search
    ([latest release](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/ext/web-search/src/tool.rs#L171-L212)), so it carries
    no success or execution claim. When `results` is absent or null the
    status is `unknown`; an empty `results` array is a result, and no status
    is reported.

  In both cases the item is checked first: one of another shape
  (`unreadable_record`) or with an unknown action (`unknown_discriminator`) is
  quarantined by itself.
- Completed `Extension` items of the kinds `clock.sleep` and
  `image_gen.generation`, and of any other kind, are not mapped and are
  quarantined by themselves (`unsupported_completed_item`). A
  parent rollout repeats its subagents' completed items under the subagent's
  `thread_id`; those copies are quarantined (`foreign_thread_item`), and the
  subagent's own rollout is the one evaluated.
- An unknown record type, completed item or content part, or a record whose
  own values exceed a canonical bound, is quarantined by itself and reported
  by session, item or call id, sequence and bound, never content; the rest of
  the rollout is still evaluated and coverage is reported as partial. A tool
  call or result whose only over-bound values are its argument or result
  values is evaluated instead, with those values replaced, and reported by the
  same coordinates as a bounded unit.
  A call id, tool name or model value that cannot be one is left out of its
  record and reported the same way. So is an ordinal out of order: the record
  keeps its place in the file. The whole source still fails where nothing
  certain says whose its records are: a first record that cannot be read, a later
  `session_meta` that cannot be read when none before it names a session, and a
  first `session_meta` that names two sessions when none after it names one. Where
  the session is known, a later `session_meta` that cannot be read is left out by
  itself (`unreadable_record`), and the records after it stay in that session. Any
  other record that names two sessions is left out by itself too
  (`conflicting_session_ids`).
- Compressed rollouts are not read. With Codex's opt-in
  `local_thread_store_compression` feature (off by default), rollouts older
  than seven days are rewritten as `.jsonl.zst` under `sessions` and
  `archived_sessions`. Discovery selects `.jsonl` files only, so a compressed
  rollout is absent from a later full-history scan and is not counted as a
  source. A session scanned or watched before it was compressed has already
  been read. Leave the feature off on hosts where Telltale must be able to
  rescan history.

OpenCode adapter notes:

- Bounded native Windows validation on 2026-10-05 used OpenCode Desktop v2.0.24
  and its live WAL-backed SQLite store. Default-root and explicit home/data-home
  discovery and metadata-only Desktop inventory were checked with isolated
  output/state paths, without `--allow-fixtures`. Emitting scans passed the
  fixture guard, but full-store acquisition reported `unbounded_value`: retained
  tool outputs exceed the existing canonical 4,096-byte string bound. Synthetic
  end-to-end emitting scans passed. This records one installation's discovery
  and inventory, not successful full-store live ingestion or complete history.
  Detailed evidence remains local; canonical limits were not relaxed.

- Telltale reads the OpenCode v2 `session_v2`/`session_message` tables of
  `opencode.db`, and the `session_part` table where OpenCode v2.4.0 and later
  keep assistant content by default; see
  [message parts](opencode-live-ingestion.md#message-parts). An older store that holds only the `message`/`part` tables is
  reported as the [retired format](#retired-formats) `opencode_message_part`
  and not read. Any other database without both tables fails as
  `unsupported_source_schema` instead of scanning empty; see
  [OpenCode live ingestion](opencode-live-ingestion.md#native-schemas).
- Of an `execute` script only the `shell` commands that it writes out are read, as of a
  Codex code-mode script: see [supported text](opencode-live-ingestion.md#supported-text).
- SQLite sources open with a 5-second `busy_timeout` so scans fail fast when OpenCode holds a write lock, surfacing a bounded `SourceReadError::Locked` failure instead of hanging indefinitely.
- Per-source acquisition reads are sequential; a single slow or contended source blocks the current scan (known limitation).
- OpenCode per-message model attribution reflects the model that generated each message, which may differ from the session's primary model when sub-agents are used.
- Desktop v2 user messages can carry `model: { modelID, providerID }`, while
  assistant messages carry scalar `modelID` and `providerID`. Both shapes are
  acquired; conflicting metadata remains ambiguous and malformed fields fail
  acquisition atomically.
- Live OpenCode SQLite stores also carry a top-level `message.session_id` column even when the JSON payload does not.
- Telltale needs all roles and tool records, not only assistant token-usage rows.

### OpenCode windows and admission

OpenCode stores are evaluated in rolling windows: a selection over the row
limit or the 8 MiB retained budget is drained in overlapping windows within one
scan (up to 64), and later scans continue any remainder. Only a window that
cannot pass its resume point fails. For a forensic pass over a whole store, use
`telltale scan --once --history all --client opencode --log-path <file>`, which
reads from the earliest message and never touches scan state. See
[OpenCode live ingestion](opencode-live-ingestion.md).

SQLite extraction additionally admits at most 100,000 delivered rows,
134,217,728 aggregate projected row-envelope bytes, and 8,388,608 bytes per
TEXT/BLOB cell or UTF-8 column name (inclusive). Every column occurrence charges
its name plus SQLite-exposed UTF-8 TEXT bytes, BLOB bytes, zero for NULL or eight
for numeric cells, including repeated joined session context. Zero-row schemas
check names but charge no aggregate bytes. Oversized sources fail atomically as
`source_limit_exceeded`, with unchanged source baseline/cursor. These fixed
internal limits have no public configuration.

Admission precedes owned row construction. It does not bound SQLite
preparation, filtering, UTF-8 conversion or engine allocation, decoded
DOM/native heap, RSS, CPU or end-to-end memory; unselected payloads are outside
its scope. A snapshot captures currently visible rows, not deleted rows or
overwritten intermediate revisions; backdated writes outside overlap are not
guaranteed. Accounting remains partial, not whole-database coverage.

Claude Code adapter notes:

- JSONL entries commonly use top-level `type` values such as `user` and `assistant`.
- An explicit outer string `type` takes precedence over nested payload types;
  a replay or unknown outer kind cannot be reinterpreted as a tool turn by a
  nested discriminator.
- Message payloads can live under `message.role`, `message.model`, and `message.content`.
- `message.content` arrays may include `text`, `tool_use`, and `tool_result` blocks; the adapter maps `tool_use` and `tool_result` blocks to their canonical Tool semantics.
- The Claude desktop app's Code tab writes the same transcripts as the CLI;
  its own `%APPDATA%\Claude\claude-code-sessions` metadata only references
  them by `cliSessionId`.
- Bookkeeping records between turns (`attachment`, `queue-operation`,
  `last-prompt`, `custom-title`, `ai-title`, `agent-name`, `atis-latch`,
  `file-history-snapshot`, `file-history-delta`, `summary`, `system`,
  `progress`, `mode`, `permission-mode`, `relocated`, `worktree-state`,
  `cost-state`, `api-request`, `api-request-blob`, `api-request-shape`, `pr-link`,
  `artifact-autoreact-ledger`, `artifact-comment-monitor`, `continued-in`) are
  counted as other native records but not projected as conversation or tool
  activity. The local Agent SDK's exact `{type: "tag", tag, sessionId}`
  entries are also bookkeeping: `tag` is a string up to 4,096 UTF-8 bytes
  (empty when cleared), and `sessionId` is a non-empty string. Other shapes
  and larger tags stay quarantined. Exact Remote Control `bridge-session`
  envelopes (`sessionId`, `bridgeSessionId`, `lastSequenceNum`,
  `ownerAccountUuid`, `ownerOrganizationUuid`) and `tools-used` envelopes
  (`sessionId` and up to 64 tool-name strings) are bookkeeping too, as are
  exact `session-owner` envelopes (`sessionId`, non-empty `accountUuid` and
  `organizationUuid` strings and an optional `via` string), exact
  `api-request-route` envelopes (`sessionId` and non-empty `credential` and
  `provider` strings) and exact `agent-setting` envelopes
  (`sessionId` and a non-empty `agentSetting` string). No published source
  defines the last three; their shapes come from current transcripts. Version 1
  `data-flow-records` (call, event and response identifiers with tool and
  server names, up to 16,384 items), `data-flow-incomplete` (numeric codes)
  and `derived-from` (source sessions and how each was derived) entries, and
  exact `fork-context-ref` entries (a subagent's parent session, last record
  and context length) are bookkeeping as well. Their shapes follow the Agent
  SDK bundled with Claude Code 2.1.332 and current transcripts; every key and
  value is checked. None of these values are projected, a `tools-used` list
  or data-flow tool name adds no tool activity, and
  any other shape stays quarantined. A `call-started` entry, which Claude Code
  writes with the input of a call before it runs, is bookkeeping only when an
  assistant record of the same session in the file holds the call. Without one,
  as when Claude Code was stopped during the call, the call is not evaluated and
  the entry stays quarantined. API request replays are opaque bookkeeping,
  not another execution of any tool calls they contain. Their nested text and
  tools contribute no activity facts. This is not inference-traffic
  normalization or a claim of full support for unpublished request schemas.
- `thinking`, `redacted_thinking`, `image`, and `document` blocks are dropped
  from messages; reasoning text is not retained.
- A message's `tool_use`/`tool_result` part keeps only its call id, name and
  error state. Arguments and results are carried once, on the linked Tool
  observation. A record that holds a call and a result counts only the call's
  own text in activity. `Bash`/`PowerShell`/`Monitor` `command`, `Write` `content`,
  `Edit` `old_string`/`new_string`, `NotebookEdit` `new_source` and `Task`/`Agent`
  `prompt` get the authored-text budget, and an all-text result array is
  joined into one direct string.
- `Monitor` watches the output of a shell command, and is read as a shell call. A
  watch of a socket (`ws`) runs no command and is none. The input keys are from the
  [Agent SDK reference](https://code.claude.com/docs/en/agent-sdk/typescript).
- The script of a `Workflow` is not read. It
  [has no shell or file access](https://code.claude.com/docs/en/workflows): the agents
  that it starts run the commands. Those are evaluated where an agent's transcript is
  under `<session>/subagents/`. Where Claude Code keeps the transcripts of a
  workflow's agents is not published and has not been checked.
- Claude Code moves a tool result over its inline limit to
  `<session>/tool-results/<name>` and leaves only a `<persisted-output>`
  notice with a short preview in the transcript. When a result is exactly one
  such notice, the adapter reads the named file from the transcript's own
  session directory (`<project>/<sessionId>/tool-results/`, also for
  `<sessionId>/subagents/*.jsonl`) and uses it as the result. Only the file
  name is taken from the notice, so a relocated or copied store resolves and a
  notice cannot name a file elsewhere. The file is opened as the transcript was,
  without following a final link, and must be UTF-8. A file that is gone or is no
  text leaves the notice and its preview as the result, and is not counted
  separately in the scan summary.
- A saved result that is too long for the 64 KiB budget of direct result text is
  evaluated in part and listed as a bounded unit. Kept are whole lines from its
  start and its end, up to that budget together. Of a file over about 1 MiB only the
  start is read, and its first lines have all the room that they fill. A line that has
  no room is left out whole. If the preview in the notice is then not in what is kept,
  as when the first line is very long, rules read the notice too. It takes its room from
  the lines, so one that fills the budget almost alone is left out for it.
- Rules read all that is kept. Evidence and session records show it only where the
  [rule for cut results](privacy-model.md#cut-results) allows it for the whole file, and
  `[redacted]` otherwise. That is always so for more than 256 KiB of text (counted as
  Telltale holds it, in Unicode NFC, not as the size of the file),
  for one that was not read to its end, and where the notice is read beside the file.
- Long results may take 4 MiB of a source, after all shorter ones have theirs. Where no
  byte budget is left for a file, the notice and its preview are evaluated and shown as
  if there was no file, and the result is listed all the same.
- An unknown record type or content block, a value of the wrong type, or a
  record whose own values exceed a canonical bound, is reported by session,
  record `uuid`, sequence and bound, never content; the rest of the
  transcript, and what can be read of that record, is still evaluated and
  coverage is reported as partial. A tool
  call or result whose only over-bound values are its argument or result
  values is evaluated instead, with those values replaced, and reported by the
  same coordinates as a bounded unit.
- An outer `sessionId` names the transcript and owns the record. Current
  Claude Code also writes an outer `session_id`, which can name a different
  session that shares the transcript (for example after a continuation).
  Beside an outer `sessionId` it is not an ownership claim and is not
  retained. A record with conflicting `sessionId` values, or with conflicting
  `session_id`, `sessionID` and `sessionId` aliases and no outer `sessionId`,
  is left out and listed as `conflicting_session_ids`, a bookkeeping record
  too. The rest of the source is evaluated.
- A full scan in which every selected Claude source fails processing, at
  acquisition, parsing, evaluation or any later stage, also emits a `warning` `operational_alert` with `alert_type=source_parse_outage`; see
  [telemetry-output.md](telemetry-output.md).

Qwen adapter notes:

- JSONL files under `.qwen/projects/**/chats` may contain `type`, `model`, `timestamp`, `sessionId`, and `usageMetadata` fields.
- `qwen.projects` uses source-owned modeled JSONL extraction with metadata
  context, tool-call/result classification, and terminal schema/unknown
  boundaries. It is not a generic JSONL fallback.
- Current ChatRecord lines (v0.25.1) hold a Gemini `Content` message:
  `parts[].text` is message text, `functionCall` and `functionResponse` parts
  are a tool request and result correlated on their `id`, and `thought` and
  media parts are dropped. A `functionResponse` whose `response` is the one
  member `output`, or `error` for a failure, has that text as its direct
  result, under the authored-text budget; the harness sets no error state. Any
  other `response`, a bare string included, keeps the structured bounds.
- A message part of a tool call or result whose value is over the nested-value
  bound refers to the call by id and name, so it never costs the message or the
  session. The call's own observation carries the value under its own bounds.
  This holds for OpenClaw and Codex records too.
- `type: system` records are counted, not projected.
- In `qwen.projects` and the older OpenClaw JSONL transcripts, a record whose
  own values exceed a canonical bound, such as a message over 256 KiB, or of an
  unknown shape, is quarantined by itself. What can be read of it, such as its
  tool calls, and the rest of the session is evaluated and coverage is reported
  as partial.

Pi adapter notes:

- Session files under `.pi/agent/sessions/<cwd-slug>/<timestamp>_<id>.jsonl`
  (session format version 3) open with a `session` header whose `id` names the
  session; no other entry carries one, so every entry belongs to the header's
  session. Two headers naming different sessions fail the source.
- `message` entries with role `user`, `assistant`, `toolResult` or
  `bashExecution` are projected. Assistant `toolCall` blocks become tool
  requests correlated with `toolResult` messages by call ID; `bashExecution`
  is a command the user ran with `!` and becomes a shell result with its exit
  code. Reasoning and image blocks are dropped.
- Session state (`thinking_level_change`, `model_change`, `usage`,
  `compaction`, `branch_summary`, `custom`, `label`, `session_info`) and
  injected context (`system`, `custom`, `branchSummary` and
  `compactionSummary` roles) are counted, never projected. `custom_message`
  (extension context) and `context_edit` (a later rewrite of an earlier
  entry's model context) are skipped as well: the append-only record of what
  was requested and returned is the evidence, not a later view of it.
- An unknown entry type or role quarantines that entry alone. Of an entry with a
  content block of an unknown or invalid shape the other blocks are evaluated.
- A tool part in a message carries only the call ID and name; the arguments
  live once, on the tool observation. `bash` and `powershell` commands,
  `write` content and a top-level `edit` `oldText`/`newText` are authored
  text with the 64 KB budget. Current `edit` calls nest their text in an
  `edits` array, which keeps the ordinary nested-value bounds: a nested
  text over 4 KB is replaced, the call and its path are still evaluated, and
  the call is reported as a bounded unit.
- Install inventory checks the `pi` launcher on `PATH`, the
  `@earendil-works/pi-coding-agent` package, and the managed launcher in
  `~/.pi/agent/bin` (`pi-managed`).
