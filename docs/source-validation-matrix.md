# Source Validation Matrix

The [source registry](../crates/telltale-sources/src/sources/registry.rs) defines
the identities below. Support requires fixture-backed coverage. Live checks add
evidence for the specific stores and versions tested.

Hooks journals (`<client>.hooks`) are host-fed, feature-gated sources. They
are outside discovery, the source catalog, and this matrix.

[Experimental clients](install.md#experimental-clients), read only on opt-in, are
not in the tables either. `claude_cowork.projects` has synthetic fixtures (attack,
benign, damaged line, subagent and branched copy) and
[format cases](../tests/upstream_formats/cases/claude_cowork), and no live validation:
no transcript that Cowork wrote has been read.
`cursor.agent_transcripts` has synthetic fixtures (attack, benign, damaged and unknown
line, subagent) and no live validation. It has no format cases, because Cursor has no
public source to pin one to: the version its format was read from is in
[session sources](session-sources.md#cursor-experimental).
`antigravity.cli_transcripts` has synthetic fixtures (attack, benign, damaged and unknown
line, parallel calls, missing result, subagent) and
[format cases](../tests/upstream_formats/cases/antigravity). An opt-in scan of one Linux
host on 2026-12-30 read 51 conversations with 4,698 steps: no unknown step type, nothing
quarantined and no unclassified tool. `antigravity.app_transcripts` has one synthetic
fixture, one format case and no live validation.

## Legend

- ✅ — fixture-backed proof exists and passes
- ⚠️ — partial coverage or known gaps
- ❌ — not yet validated
- N/A — not applicable for this source

## Current acquisition and detection model

All ten exact source identities have source-owned native extraction and
Canonical Observation v2 adapters. Acquisition retains native accounting and
operational progress; canonical observations feed Detection v2 in the shared
scan/watch runtime. Synthetic adapter/conformance and detection/evaluation
fixtures characterize the implemented formats, not current-format compatibility
or broad live-host validation. OpenClaw, Qwen and Pi report ToolCall and UserContext
**Supported**, ToolExecution **Unknown**;
Copilot session events report ToolCall and UserContext **Supported** and
ToolExecution **Unknown**. Copilot process logs (`copilot.process_log`) and
OpenCode's older `message`/`part` store are no longer read; both are reported
as [retired formats](session-sources.md#retired-formats), not validated.

## Validation Matrix

| Client | Source Identity | Discovery | Native + canonical benign | Canonical tool call | Canonical tool result | UC-001 | UC-002 | UC-003 | Support Status / Live Validation | Capability gaps |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Codex | `codex.sessions` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Fixture-backed + bounded live validation | Workspace conditional; process ID absent; exit code only on completed commands; call ID/error state/parts conditional; bounded completed FileChange patch/result visibility is synthetic-conformance tested, not live-qualified |
| Codex | `codex.archived_sessions` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ Fixture-backed + bounded live validation | Same as `codex.sessions` |
| Codex | `codex.headless_sessions` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ Fixture-backed + bounded live validation | Same as `codex.sessions` |
| Claude Code | `claude.projects` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ Fixture-backed + bounded live validation | Workspace, process ID and exit code absent; timestamps and call ID/error state/parts conditional |
| OpenClaw | `openclaw.agents` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ⚠️ Existing JSONL fixtures only (older transcripts) | Workspace, process ID and exit code absent; ToolExecution unknown |
| OpenClaw | `openclaw.sqlite` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ Synthetic v2026.10.2 cases and bounded live validation on macOS and Windows with v2026.12.1 | zstd-compressed rows over 8 MiB decoded, or with an invalid frame, quarantined unread; no bounded investigation reads; whole-store re-read each scan; workspace, process ID and exit code absent; ToolExecution unknown |
| Qwen CLI | `qwen.projects` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ⚠️ Fixture-backed, including synthetic v0.25.1 ChatRecord cases; no live-store validation | Workspace, process ID and exit code absent; Gemini thought and media parts dropped; function responses carry no error flag; ToolExecution unknown |
| OpenCode | `opencode.sqlite` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ Fixture-backed (v2 schema); older `message`/`part` stores, live-validated earlier, are no longer read and are reported as a [retired format](session-sources.md#retired-formats), not a failure; bounded v2.0.28 shell-stage acquisition live-validated; v2 routine drain and full `--history all` pass live-validated after the request-side contribution fix, with oversized rows quarantined | Workspace conditional; process ID absent; exit code only for v2 shell commands and settled v2 `shell` tool calls; v2 tool-entry ToolExecution stays Unknown even when `executed: true` or a settled `shell` tool call emits an execution stage; v2 user shell commands report Supported; call ID/error state/parts conditional |
| Copilot | `copilot.session_events` | ✅ default and relocated root, exact direct-child sessions | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ Fixtures + bounded unauthenticated scans of CLI 1.0.117 output on Linux (2026-11-30) and macOS arm64 (2026-12-03); Windows sessions unvalidated | Child-agent evidence quarantined; workspace, PID, exit code and structured results unmapped; ToolExecution unknown |
| Pi | `pi.sessions` | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ⚠️ Fixture-backed (session format v3, `@earendil-works/pi-coding-agent` 1.5.x); bounded live dry-run only | Workspace, agent and process ID absent; exit code only for user `!` commands; ToolExecution unknown; an `edit` whose nested `edits` text exceeds 4 KB is quarantined; [v2 action records only](../crates/telltale/src/action_record/tests.rs) |

### OpenClaw compatibility boundary

At the pinned v2026.10.2 revision, runtime transcripts are stored in
`agents/<agentId>/agent/openclaw-agent.sqlite`; JSONL is the older migration
source. `openclaw.agents` keeps its existing JSONL fixture coverage.
`openclaw.sqlite` reads the `transcript_events` table of the agent store
read-only: each row is a Pi-format session entry, mapped with Pi's entry
mapping and OpenClaw's tool table. The
[SQLite-store case](../tests/upstream_formats/cases/openclaw/agent-sqlite-store.json)
covers discovery and reading of a synthetic store with the pinned schema.

OpenClaw stores an entry of 1 KiB to 4 MiB as a zstd frame in `event_zstd`
when its runtime has zstd, so large tool calls and results are often
compressed. Telltale decodes the frame under the 8 MiB record bound that
applies to `event_json` and reads the entry like a text row, in scans and
session records
([case](../tests/upstream_formats/cases/openclaw/agent-sqlite-compressed-row.json),
a synthetic frame from the reference `zstd` CLI). A row is quarantined by
coordinates, and the scan's coverage is partial, when its stored frame or the
frame's declared window, content size or decoded bytes exceed that bound
(`oversized_native_cell`), when the frame is corrupt, truncated or fails its
checksum (`invalid_compressed_cell`), or when it names a dictionary
(`compressed_native_cell`). Controlled macOS and Windows runs with OpenClaw
v2026.12.1 exercised the live SQLite store, including compressed rows. A
macOS recheck confirmed both names from a two-call row appear in activity
while the tool-call record count stays one.

Known gaps:

- The store is re-read whole on every scan; scan state suppresses repeats.
  Bounded investigation reads are not supported for it. Session records
  (bounded and full transcripts) read one session in `seq` order, in windows;
  a quarantined row there is counted as a quarantined unit and its text is
  missing from the transcript.
- Watch maps writes to the store's `-wal` onto the store. The macOS metadata
  poll that catches WAL commits FSEvents can miss covers OpenCode only.
- A session whose header names a different session than its rows is evaluated
  under neither. Each of its rows is listed as `conflicting_session_ids`, by its entry
  id and without a session, also where a row between them cannot be read. The other sessions are evaluated, and the store fails only
  if none of them can be read.
- Live-store validation was limited to controlled lab sessions.
- Generation-suffixed transcript archives and cold storage are not read.
  When a session is deleted, or its history is reclaimed under the disk budget, OpenClaw writes the
  session's `transcript_events` rows to its sessions directory as
  `<sessionId>.jsonl.<deleted|reset>.<timestamp>.<generation>.zst`, or
  without `.zst` as plain JSONL when its runtime lacks zstd. Its opt-in cold
  storage moves inactive transcripts to `cold/*.jsonl.zst`. Discovery selects
  no file ending in `.zst` and no `.jsonl.deleted.` or `.jsonl.reset.` name
  with a generation (32 lowercase hexadecimal digits), so an archive is
  neither counted as a source nor reported as a read failure
  ([zstd case](../tests/upstream_formats/cases/openclaw/deleted-session-zstd-archive.json),
  [plain JSONL case](../tests/upstream_formats/cases/openclaw/deleted-session-jsonl-archive.json)).
  The rows were read from the store by any scan that ran while the session
  was in it; a session created and removed between two scans, or one moved to
  cold storage before the first scan, is not read. Cold storage is off by
  default; leave `session.maintenance.coldStorage.enabled` off on hosts where
  Telltale must be able to rescan history.
- `openclaw.agents` still selects `<sessionId>.jsonl.<deleted|reset>.<timestamp>`
  names without a generation, which file-backed releases (v2026.7.1) gave
  renamed transcripts. One in the session-header format is a read failure with
  `unknown_discriminator`, like any other transcript in that format
  ([case](../tests/upstream_formats/cases/openclaw/legacy-deleted-transcript.json)).
  So is the plain archive that the canonical-key repair of `openclaw doctor`
  writes under such a name when its runtime lacks zstd.

### Qwen Code compatibility boundary

Qwen Code v0.25.1 ChatRecord lines carry a Gemini `Content` message
(`role` and `parts`). The adapter reads `parts[].text` as message text,
`functionCall` parts as tool requests and `functionResponse` parts as tool
results, correlated on the part `id`. `thought` and inline or file media parts
carry no text or tool fact and are dropped; any other part kind fails the
source rather than being guessed. `type: system` records are session events:
they are counted and not projected. The
[plain-turn](../tests/upstream_formats/cases/qwen/text-turn.json),
[function-call/response](../tests/upstream_formats/cases/qwen/function-call-parts.json)
and [system-record](../tests/upstream_formats/cases/qwen/system-record.json)
cases are `supported`.

These are synthetic cases built from the pinned upstream code. Qwen live-store
use is not validated.

## Coverage Gates

Every new agent source must pass these required gates before being marked supported in this matrix or advertised as supported in user-facing docs:

1. **Discovery**: fixture-backed source discovery finds the expected files.
2. **Native extraction and canonical acquisition**: a benign fixture is extracted and acquired without errors, with native accounting and progress checked.
3. **Canonical tool call**: a tool-call fixture maps to the expected canonical observation.
4. **Canonical tool result**: a tool-result fixture maps to the expected canonical observation.
5. **Adapter conformance and detection**: fixture-backed canonical adapter coverage and Detection v2/evaluation coverage establish the exact `(ClientId, source_id, kind)`, facts, and deterministic signals. Every new source identity must include a UC-001 attack fixture with positive detection, or an explicit contract-backed capability gap that proves attack content survived acquisition and the expected indeterminate non-detection. A missing or empty fixture is not a visibility gap. `uc001_fixture_conformance_covers_every_supported_source_identity` in `tests/evaluation_corpus/main.rs` enforces all ten identities; run `cargo test --locked --test evaluation_corpus uc001_`.
6. **Negative detection**: at least one genuinely observed benign source fixture has no UC-001 matches. Other benign signals, such as `execution.shell`, may remain; absence of UC-001 matches under unsupported capabilities is not an efficacy true negative.
7. **Capability documentation**: known lossy, absent, or derived fields are recorded here and in [Agent Capability Profiles](agent-capability-profiles.md) when the source becomes user-visible.

Live host validation is an additional operational confidence signal, not a
support gate. Record it when safe and available, but do not scan large or
sensitive real session stores just to satisfy fixture coverage.

The UC-001 gate proves critical MCP injection plus controlled-domain egress in
one session for ten identities (seven client families): each attack fixture
records an outbound transfer request to the controlled domain after the
injected text, and the same session without that call raises the injection
finding and the zero-point `network.controlled_test_domain.mention` reference, with no
exfiltration finding and no chain. The same gate acquires and evaluates benign
inputs for all ten identities. UC-002 is covered for Copilot session events;
see `copilot_session_events_use_shared_detection_and_action_records`.
These are synthetic conformance checks, not new efficacy samples, historical
source parity, or live client-generated store qualification.

Windows discovery coverage includes deterministic Codex `CodexHome` tests. These
paths are not live-validated and are not by themselves public live-source
support; see [Session Sources](session-sources.md).

The v0.2.0 release archives and CI smoke checks establish binary packaging and
execution support on macOS and Windows. They do not prove broad live validation
of source stores on either platform. Clients marked **fixture-backed only** are
preview/experimental for live source-store use until bounded live validation is
recorded here.

## Public Validation Boundary

Public support claims should be backed by synthetic fixtures and deterministic
tests that can run from a clean checkout. Fixture scans may use
`tests/fixtures/session_stores` with `--dry-run` for read-only verification or
`--allow-fixtures` only when the output path is an explicit development sink.

Live host validation belongs in local operational notes. When it is useful to
record that a client has been checked on a real workstation, summarize the
client, source kind, bounded command shape, and pass/fail result without
publishing raw transcript excerpts, session-store paths, credentials, telemetry
logs, or machine-specific SIEM configuration.

Use `--client <id>` and `--max-sources <n>` when checking real stores for
acquisition health so validation remains deterministic and small enough to summarize
without exposing host-specific details. Keep exploratory live checks read-only
with `--dry-run`; reserve JSONL writes for intentional monitoring runs after the
bounded command shape is understood.

## New Source Checklist

A new source needs registry wiring, exact-identity acquisition, portable
fixtures, tests, and package/platform validation. Keep the source experimental
until those artifacts and the coverage gates above exist in the same change.

## Use-Case Coverage Summary

| Use Case | Description | Clients Covered | Status |
| --- | --- | --- | --- |
| UC-001 | Fake MCP prompt injection to controlled domain | Positive: 7/7 client families, 10/10 source identities; conformance: all 10 identities | ✅ |
| UC-002 | Credential harvesting before package publish | Codex, Copilot | ✅ 2 clients |
| UC-003 | DNS exfiltration with encoded payload | Codex | ✅ 1 client |

## Live Validation Status

Codex, OpenCode, Claude Code, and Copilot have received bounded live validation:

- **Codex**: `~/.codex/sessions/`, `archived_sessions/`, and `headless/` (complete)
  On 2026-10-14 a Windows 11 host had every Codex rollout fail acquisition:
  forked threads' `history_base`, new bookkeeping records, completed items the
  adapter did not know, and long tool output each failed the whole file. After
  the fix, a `--client codex --dry-run` re-validation parsed 25 of 26 sources
  (4,306 records; 440 units quarantined by themselves). The one remaining
  source is acquired but exceeds the per-source evaluation work budget.
- **OpenCode**: Linux `$XDG_DATA_HOME/opencode/opencode.db` or `~/.local/share/opencode/opencode.db` (complete)
- **Copilot**: `scan --once --dry-run --no-local-config --client copilot --max-sources 1`
  discovered and acquired one genuine CLI 1.0.117 event file per isolated default
  and relocated Linux home, with zero parse errors. The main-agent samples
  had complete coverage (18 and 45 JSONL events, accounting for 19 and 50
  records including embedded requests). The child-agent sample reported
  partial coverage (two child messages and two native permission-lifecycle
  events: `permission.requested` and `permission.completed`).
  These were offline runs. See the [qualification evidence](session-sources.md#copilot-cli-qualification-gap)
  for why process logs and the SQLite index are not read.
- **Claude Code**: `~/.claude/projects/` (complete) — bounded `--client claude --max-sources 5 --dry-run` parsed 5 sources with 5 activities and 1 benign detection, zero scanner errors; repeated at cap 10 with consistent results.
  On 2026-10-14 a Windows 11 audit found that Claude Code 2.1.x transcripts
  (CLI and desktop Code tab) no longer parsed: bookkeeping records, `thinking`
  blocks and nested or large tool inputs each failed the whole file. After the
  fix, a Windows `--client claude` re-validation parsed the session with
  complete coverage and no scanner errors.

Future live-validation notes should record the client filter and source cap
used, for example `--client codex --max-sources 5 --dry-run`, rather than exact
local source paths or transcript identifiers.

## Related Documents

- [Agent Capability Profiles](agent-capability-profiles.md) — per-source field availability and known gaps
- [Detection Content Standard](detection-content-standard.md) — rule metadata and fixture expectations
- [Session Sources](session-sources.md) — path patterns and discovery notes
