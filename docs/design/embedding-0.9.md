# Embedding Telltale 0.9

Note, 2026-12-20: by maintainer decision this design ships in 0.8.6, a patch
release, instead of a 0.9 line; 0.8.6 is prepared but not yet tagged or
published. Elsewhere in this record "0.9" is the planning name for that
release. See the [0.8.6 migration guide](../migrations/0.8.6.md).

Approved direction for [#500](https://github.com/Dark-Roast-Cyber/telltale/issues/500).
Baseline: Telltale 0.8.5 (`aa0886c`). The [embedding guide](../embedding.md)
describes the shipped API.

## What the caller needs

The [usage inventory](https://github.com/Dark-Roast-Cyber/telltale/issues/501#issuecomment-7877691950)
is for a downstream embedding consumer using a vendored 0.6.0 fork.
`Pipeline::builder().build()` and `detect_records` appear in tests. The
running scanner compiles rules and calls discovery, parsing and detection
directly. The migration crosses the [0.7 removal of flattened records](../migrations/0.7.0.md#removed-transitional-source-apis).
Moving imports alone would leave the scanner without its inputs.

| Observed use | Required 0.9 behavior |
| --- | --- |
| One background worker scans synchronously. Directory watchers wake it; a periodic scan covers missed changes. | Return watch roots and sources for the same explicit profile and client selection. Let the caller filter changed stores and drive a blocking pipeline. |
| Startup validates a profile root and compiles bundled rules. Extra YAML and policy inputs exist but are unset on the normal path. Build failures are retried. | Build offline with defaults. Validate a replacement before swapping it in. Expose the effective catalog and semantic identity for rebaselining. |
| Invalid root, degraded discovery, empty store and parse failure have different outcomes. | Return typed failures and bounded diagnostics. Best effort must be explicit; an incomplete listing cannot establish that a source vanished. |
| Each matching occurrence supplies its own session, evidence highlights, destination data and nearby context. A session summary loses repeated actions. | Use detailed findings and `action_records_v2()`. Check highlights, destinations and session ownership on synthetic multi-session stores. Do not export rule regexes or reconstruct matches from event prose. |
| The same parse also feeds optional transcripts, including sessions with no matches. | Keep paged, sanitized `read_session_records` independent of findings. Use `session_record_link()` when present. A later read can see a changed store; verify the record key and handle cursor changes. Measure the extra read. |
| Replay suppression, backfill, pending delivery, acknowledgments and persistence belong to the caller. | Supply delivery aliases and provenance. Keep delivery state, source resume tokens and transcript cursors distinct. A refused handoff stays pending; a scan is not an acknowledgment. |
| Install signals and MCP inventory run independently. A separate reader validates serialized Event 3 with `Event3Record::from_json`. | Keep explicit inventory inputs and strict wire readers. Action records require a versioned reader migration; they cannot be sent to an Event 3 parser. |

The caller supplies its profile and state paths. Inventory currently calls
`InstallInventoryContext::current()` rather than reading `HOME`/`USERPROFILE`,
`PATH` and `VSCODE_EXTENSIONS` itself. Explicit profile discovery avoids the
special `.` environment mode. No production call site sets Telltale
thresholds, runs the Hooks engine or supplies live tool calls. The scanner needs per-action **output**;
that is separate from accepting in-memory **input** (#502).

## Current surface and side effects

- A wide facade. `crates/telltale/src/lib.rs` exposes discovery, rule content,
  detection, records, feeds and runtime internals. `docs/embedding.md` needs a
  four-tier table (Supported, Compatibility, Unstable, Not an API) to say what
  a host may rely on, and `telltale_core::hooks` (14 public submodules) is not
  classified in that table at all.
- Process-global state.
  - Risk thresholds are set once per process
    (`telltale_schema::scoring::CONFIGURED_THRESHOLDS`, a `OnceLock`, read by
    every Event 3 constructor). Two pipelines in one process cannot differ.
  - Regex caches are global behind mutexes
    (`crates/telltale-rules/src/lib.rs` `SHARED_REGEXES`;
    `crates/telltale-detect/src/v2/actions.rs` `PATTERNS`, which calls
    `.expect` on the lock).
- Ambient inputs read inside library crates.
  - Environment: `HOME`, `USERPROFILE`, `XDG_DATA_HOME`, `LOCALAPPDATA`,
    `APPDATA`, `PATH`, `VSCODE_EXTENSIONS`, `XDG_RUNTIME_DIR`,
    `TELLTALE_PROJECT_CONFIG` and per-store override variables
    (`telltale-discover/src/discovery.rs`, `projects.rs`;
    `telltale-sources/src/install_inventory.rs`, `paths.rs`;
    `telltale/src/hooks/config.rs`, `evaluator.rs`).
  - Output: `eprintln!` in `telltale-discover/src/projects.rs`,
    `telltale/src/hooks/runtime.rs` and `hooks/telemetry.rs`.
  - `std::process::exit` in `hooks/evaluator/daemon.rs`, reachable because
    `hooks` is a default feature of `telltale-core`.
- No way to hand Telltale a tool call the host already holds. Record
  evaluation over caller-built records was removed; the Hooks runtime gets a
  verdict by writing a native journal window to disk and scanning it
  (`docs/hooks/adr/0002-pending-action-evaluation.md`).
- No cancellation or deadline for a scan, and no structured progress.
- A source pin or vendored tree is needed for the current workspace.

## Target API

### One supported module: `telltale_core` (#501)

Keep the crate root. Adding `embed` alongside it would give every type two
paths; moving everything under `embed` would break working imports for no
gain. Keep the common blocking call short:

```rust
use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError, Source, SourceScan};

fn scan(sources: &[Source]) -> Result<Vec<SourceScan>, PipelineError> {
    let pipeline = Pipeline::builder().build()?;
    pipeline.scan_sources_detailed(sources, &DetailedEvaluationOptions::default())
}
```

Build once and reuse the immutable `Send + Sync` pipeline across calls.
The root exports these operations and the types needed to use their results:

| Operation | Supported entry points |
| --- | --- |
| Configure | `Pipeline::builder`, `PipelineBuilder` with thresholds, rule packages, organization, rules, override and policy documents; `skipped_overrides`, `effective_configuration`, `rule_catalog_document`, `semantic_provenance` |
| Locate | `discover_sources`, `discover_sources_best_effort`, `discover_watch_roots_for_clients` with explicit roots; `ClientId`, `SourceKind`, `Source` (see [discovery as shipped](#discovery-as-shipped-in-086)) |
| Inspect | `collect_install_inventory_with_context`, `collect_mcp_inventory` with explicit inputs and bounded observations |
| Scan | `scan_root_detailed`, `scan_sources_detailed`, `scan_source_detailed_resuming`, `scan_sessions`, `ResumeToken`, `DetailedEvaluationOptions`, `SourceScan` with failure, coverage, limits, quarantine and bounded units |
| Consume | `ActionFinding`, `ActionRecordV2`, delivery keys and aliases, session Event 3, `read_session_records`, `SessionRecordOptions`, `SessionRecordPage` and typed errors |

Make helpers private or `pub(crate)`. Remove compatibility scans and raw
occurrence exports, except one session-only scan: `Pipeline::scan_sessions`
returns `SourceScan` values with failure, coverage, quarantine and bounded
units but no actions. Action evaluation retains evidence, context and records
per action and charges redaction work conservatively, so it can exceed
per-source capacity (thousands of matching calls, or evidence near the string
bound) where the session projection fits. Hosts fall back to `scan_sessions`
only when `SourceScanFailure::capacity_exceeded()` is true; its empty actions
mean not requested, and it never offers a resume token. Making action
projection degrade or redaction charge linearly is separate work. Keep strict Event 3, action v1/v2 and Hooks record
readers available from `telltale-schema` without a scanner dependency.
Move optional feeds, investigation and cross-crate CLI seams out of the
default surface; a separate crate cannot call `pub(crate)` helpers, so
gate necessary public seams explicitly. Hiding docs alone does not shrink
the API. Keep `HooksRecordFeed` unstable pending #310's native rotation,
cursor and partial-write tests. Do not promise gap-free lockless rotation.

### Explicit inputs and isolation (#494)

- `PipelineBuilder::risk_thresholds(RiskThresholds)` defaults to 20/50/70/90.
  Validate at build time. Pass the value to all five Event 3 assessment
  sites, including CLI-only projections. Remove `configure_thresholds`,
  `load_thresholds` and their `OnceLock` together. Changing a band must
  not change rule points, action semantics or replay keys.
- Deduplicate rule regexes within a build. Compile closed native predicates
  into the plan. Delete both mutable global maps. Fail compilation with a
  typed code; replace boxed compilation causes at the boundary. Never echo
  input text, unwrap, expect or add unsafe code on library paths.
- Pass owned path values, not an environment trait. `DiscoveryOptions`
  supplies optional data/config directories, project roots and per-store
  overrides; defaults derive layouts from the supplied root. Reuse the same
  resolution for watching and scanning. Relocations do not grant new trust
  anchors. `.` means the supplied directory in the library. The standalone
  CLI resolves the user profile, platform defaults and optional environment
  overrides, including project paths, then passes values explicitly. Move
  `InstallInventoryContext::current()` and Hooks runtime path lookup there.
  No settings file or environment variable is required to build a pipeline.
  As shipped, the CLI reads the variables and passes them to Hooks
  (`HooksEnvironment::from_lookup`, `with_temp_dir`); the opt-in Hooks code
  still derives its paths from those values, reads the current executable
  and directory, and keeps a set-once build identity and a record-ID
  counter. The embedding guide documents this as the isolation exception
  (owner decision, 2026-12-20). `DiscoveryOptions` did not ship; see
  [discovery as shipped](#discovery-as-shipped-in-086).
- Set `default = []`. The CLI enables `hooks`; its engine is not a supported
  embedding API. Move process exit, printing and environment access to the
  executable even with features enabled. Return diagnostics to the caller.

### Bounded work (#503)

Keep scheduling outside the library. Add optional per-call `ScanControl`
with a monotonic deadline and a caller-owned cancellation flag, both unset
by default. A source boundary alone cannot interrupt one large store. Check
between bounded reads and evaluation units as well as between sources.
This is cooperative; a blocked OS read can outlast a deadline.

Controlled batches return completed scans and an explicit stop reason even
when cancelled before the first source. For an interrupted source report
partial completion with a cancellation or deadline `VisibilityLimit`.
Return only finalized work. Never advance a resume token past unfinished
work; replay from the previous safe boundary if necessary. Preserve genuine
source failures. Discovery warnings belong on the discovery result, even
when there are no sources (narrowed; see
[discovery as shipped](#discovery-as-shipped-in-086)). Test pre-cancellation, mid-source cancellation,
expiry, safe replay and silent success and failure on every public scan path.

### Discovery as shipped in 0.8.6

Narrowed 2026-12-20 (owner-approved). The text above promised more
discovery than 0.8.6 ships. The usage inventory shows the host calling only
the three discovery functions below, and #500 drops proposals that real
usage does not support.

- 0.8.6 ships `discover_sources` (checked: a typed `DiscoveryError`),
  `discover_sources_best_effort` (explicit; a plain list) and
  `discover_watch_roots_for_clients`. `DiscoveryRoot` and `ProfileRoots`
  carry the explicit profile, relocations and store overrides;
  `profile_setting_names` lists the settings a `ProfileRoots` can take. There is no
  `DiscoveryOptions`, and project-root selection is not at the supported
  root.
- Client selection: the caller filters the `Source` values it gets; watch
  roots take the client list.
- A best-effort listing is incomplete by definition and does not report
  which stores it skipped. A host that needs to know whether a listing is
  complete calls checked discovery first and treats a failure as
  "incomplete, nothing vanished".
- A discovery result that names skipped stores is additive and deferred
  until a host needs it.

### Deferred: host-fed calls (#502)

Do not ship host-fed calls in 0.9. The observed caller needs store scans.
The [Hooks journal](../hooks/adr/0002-pending-action-evaluation.md)
is an internal encoding, and the engine still uses a file. A generic
tool/arguments/result struct would require a second interpretation of
source identity, stages, tool names and pairing. Do not restore
`NormalizedRecord` or expose the Hooks engine.

If revisited, prototype a bounded borrowed native window through the owning adapter,
then reuse COv2, Detection v2 and projection. Keep filesystem verification
on the disk path. Supply explicit logical source identity and observation
time for memory input; never canonicalize a path or create a temporary
file there. Enforce byte and unit limits before parsing. Reject unsupported
source pairs and over-limit windows explicitly. Test pending and completed
calls, including correlation with prior calls and malformed input.

For parity, use the same client, source ID, resolved identity, time, window
and options. Compare complete `ActionRecordV2` values with a deterministic
test event-ID source. Production `session_event_id` links to a fresh UUID
per scan; independently verify each link against its own Event 3. Comparing
unrelated Hooks and store identities or dropping identity fields would miss
delivery regressions. Public promotion also needs a documented native input
contract and pending verdict semantics.

## Migration and acceptance

- **#501:** Compile `tests/embedding-consumer` using only the `telltale_core` root
  for the scanner. Exercise the default build and `opencode-sqlite` with the
  existing SQLx coexistence check. On a local consumer branch, prove startup,
  watch discovery, a repeated action, transcript paging, degraded reads and
  rejected delivery with synthetic data. Test the receiving parser as well as
  the producer. A facade-only build cannot prove this migration.
- **#494:** In one subprocess synchronize two threads scanning the same input
  with different thresholds and disjoint discovery settings. Assert different
  Event 3 bands for the same score, correct roots and no cross-talk in either
  build order. Capture stderr on success and failure. Poison ambient paths
  in the child and audit production library calls for environment access:
  empty output or an empty environment alone proves no such thing.
- **Every breaking PR:** Record each removed or renamed path, changed default
  and replacement in `CHANGELOG.md` and `docs/migrations/0.8.6.md`. Document
  each public item in rustdoc and index supported items in `docs/embedding.md`.
  Cover each new operation, including invalid inputs. Preserve Event 3.0,
  Rule v2 and action record schemas.
- **#504:** Keep the existing package names and [graph-derived publication
  order](../versioning.md#cratesio-publication). Check packaged crates together
  in a staging registry before the publish dry run. Registry availability and
  actual publication are separate gates. Establish a reviewed 0.9 API baseline
  after the intentional breaks. Run `cargo semver-checks` in CI and release
  checks for the public crate with default and supported optional features.
  It checks crate APIs, not one hand-picked module. Verify a removed method
  fails the job; retain the MSRV, wire and independent consumer checks.
