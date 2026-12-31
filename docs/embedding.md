# Embedding Telltale

Telltale can run inside another Rust application, such as an EDR agent, an
endpoint security tool, or an inference proxy, as an ordinary Cargo dependency.
The embedded pipeline returns findings and events as values. The host decides
where they go, how to deliver them, and when to exit.

The versioned state file, sidecar locking, and platform-qualified local JSONL
durability belong to the standalone CLI. This version does not migrate scanner
state; published v0.7.0 and v0.7.1 retain `migrate state`. Embedding hosts own
persistence and delivery while using the same analytic and event semantics.

## Contract at a glance

**Telltale owns** acquisition, canonical observations, Detection v2, action
findings, contributions, redacted evidence, same-pass context, conditional replay
identity, semantic provenance, bundled rule metadata, and their versioned wire
forms: Event 3, action records v1 and v2, and rule catalog v2.

**The host owns** watchers, debounce, safety scans and backfill, enabled/disabled
lifecycle and allowlists, seen/excluded/pending state, rebaseline, ACK and retry,
fleet wire/IPC and version migration, host identity, promotion thresholds,
incident grouping, storage, rendering, inference, catalog publication, and pin
refresh. Returning a finding is not durable delivery.

### Surface classification

This section classifies the surface of 0.9.0. Since 0.8.6 the `telltale_core` crate
root is the supported API; the [0.8.6 migration guide](migrations/0.8.6.md) lists each
removed or moved path, and the [0.9.0 migration guide](migrations/0.9.0.md) what
changed after it.
For the surface published in v0.8.0 through v0.8.5, see the [0.8.0 migration guide](migrations/0.8.0.md)
and the [changelog](../CHANGELOG.md). The last 0.7 stable, v0.7.5, has a smaller
surface; see [What published 0.7.5 has](#what-published-075-has).

| Class | Surface | Meaning |
| --- | --- | --- |
| Supported | Every item at the `telltale_core` root in the default build, listed in the [supported item index](#supported-item-index), except the two Compatibility items below, and the `opencode-sqlite` feature | The adoption path. Changes are deliberate and recorded in a migration guide or the [changelog](../CHANGELOG.md). |
| Supported | `hooks_record` (re-exported `telltale_schema::hooks_record`): `HooksRecordV1`, its wire types, schema and bound | [Strict readback of one Hooks JSONL record](hooks/adr/0005-telemetry-envelope.md#addendum-2026-11-26-strict-readback), including its embedded action records. The writer caps lines at 16 MiB including the line feed and each envelope array at 1024 items, and replaces runtime records over either bound with `telemetry_record_too_large` errors. Available without the `hooks` feature. |
| Supported | `local-event-feed` feature (opt-in): `LocalEventFeed`, `LocalEventFeedConfig`, `LocalEventFeedError`, `LocalEventFeedErrorCode`, `FeedBatch`, `FeedLimits`, `FeedNotice`, `FeedNoticeCode`, `StartupMode`, `PathProfile`, `PathDefaults` | Bounded read-only polling of a local Event 3 JSONL file; see [telemetry output](telemetry-output.md#runtime-neutral-local-journal-polling). |
| Compatibility | `discover_mcp_inventory_servers` and its `McpServerInventory` | Raw MCP server discovery that also walks workspace configurations, for existing callers. New integrations use `collect_mcp_inventory`. |
| Unstable | `hooks-record-feed` feature: `HooksRecordFeed`, `HooksRecordFeedConfig`, `HooksRecordCursor`, `HooksRecordBatch`, `HooksRecordRejection`, `HooksRecordFeedError` (with `FeedNotice`, `FeedNoticeCode` and `StartupMode`) | [Incremental Hooks JSONL polling](#hooks-record-feed) without the `hooks` feature. The persisted cursor and lockless rotation recovery are newly introduced; native Windows and macOS qualification is pending. |
| Unstable | `investigation` feature: the `investigation` module, including `OccurrenceId` | [Contextual investigation](#contextual-investigation) of an Event 3 detection. Usable, but may change or be removed with notice. |
| Unstable | `telltale_sources::compression` (`zstd` feature) | Usable, but may change or be removed with notice. |
| Not an API | `hooks` feature (off by default) | The pre-execution engine behind `telltale hooks`. The `telltale` executable enables it; a host does not. |
| Not an API | `cli-seams` feature: `canonical_runtime`, `inventory`, `provenance`, `rule_resolution`, `windows_security` | Seams shared with the `telltale` executable. Private without the feature; never enable it in a host. |
| Not an API | Lower-level crate modules, and the seams behind session records (`telltale_schema::event::redact_multiline_bounded` and `redact_multiline_full`, `telltale_discover::discovery::check_sqlite_store`, and in `telltale_sources::acquisition` `acquire_transcript`, `transcript_message_text`, `TranscriptReadOptions`, `TranscriptEntry`, `TranscriptBatch`, `TranscriptPositions`, `TranscriptOrderBudget` and what asks for and reports them, `MAX_TRANSCRIPT_SOURCE_BYTES`), which are public for the other crates and hidden from the API docs | Implementation seams, not a source-adapter, detector, or plugin ABI. |

Root re-exports such as `Source`, `Event`, and error types are supported
through the root path; they do not make every public module of the originating
crate a stable embedding API.

### Hooks record feed

Construct `HooksRecordFeed::new(HooksRecordFeedConfig::new(path, startup))`
with the active records path and `StartupMode::Beginning`, `End`, or
`Recent { max_events, max_bytes }`. Beginning includes kept generations.
End starts after the last complete line. Recent searches a bounded suffix
for the last requested valid records and reports rejected lines it encounters
in the selected window. If Recent selects nothing, it anchors End to that
initial snapshot, not a later poll. If a poll finds no journal, one that appears
later is read from its start in every mode. An incomplete active line is deferred
until its LF arrives, including across a persisted checkpoint.

Poll on the embedding host's cadence. Each batch bounds nonempty complete lines
examined and wire bytes read or returned; generation discovery has separate
bounds. Persist `feed.cursor()` with serde after you handle the batch, and
pass it back to `HooksRecordFeed::resume`. The token stores no record text
or filesystem path. A `generation_gap` notice means records may have been
lost; the feed restarts from the oldest available position and can replay
records the host already handled. Physical identity and head verification
detect replacement and ordinary truncation, but cannot distinguish an
in-place rewrite with an identical head and boundary that restores the
file to at least the checkpoint length before polling.
A writer that cannot take the rotation lock appends anyway. If that append
races with rotation, a feed that has already moved past the just-archived file
can miss the record. `telltale hooks allow` can still find the record while the
archive is retained.
Before appending, the writer separates an unterminated fragment from the next
record with an LF on the same open file (best effort without the lock). A
malformed fragment completed this way is rejected separately; the new record
keeps its 16 MiB limit. Incomplete archived tails remain skipped.
Empty separator lines advance the cursor without a rejection. Records files
must be regular files with at most one hard link; both writer and feed refuse
multiply linked files.

### What published 0.7.5 has

Published v0.7.5, the last 0.7 stable release, has the 0.7 facade: detailed
scans and resume tokens, `SourceScan` without `bounded_units()` or
`action_records_v2()`, `ActionFinding` without `destination_facts()`,
`ActionRecordV1`, `rule_catalog_document` with `RuleCatalogV1`, the
compatibility scans `scan_sources`, `scan_root` and `scan_*_with_occurrences`
(removed in 0.8.6), `LocalEventFeed` without a feature, and public
`investigation` and `inventory` modules. Its Rust API names a rule compile
error `RuleV1CompileError`.

New in 0.8 (published v0.8.0, v0.8.1, v0.8.3, v0.8.4 and v0.8.5), and not in v0.7.5:

- `SourceScan::bounded_units()`, `SourceScan::action_records_v2()`,
  `ActionRecordV2`, and `ActionFinding::destination_facts()` with
  `DestinationFacts`.
- Session records: `Pipeline::read_session_records` and the
  `session_records` module, including full transcripts.
- Rule catalog v2 (`RuleCatalogV2`, which replaces `RuleCatalogV1`),
  `Pipeline::rule_catalog`, `Pipeline::rule_catalog_document`,
  `Pipeline::effective_configuration` with `EffectiveConfigurationV1`, and
  `PipelineBuilder::skip_unknown_override_rules` with
  `Pipeline::skipped_overrides`.
- The `hooks` feature (`telltale_core::hooks`), Hooks record readback
  (`HooksRecordV1`) and the unstable `HooksRecordFeed`, and the unstable
  `rule_resolution` module.
- The `telltale-discover` crate.

The [0.8.0 migration guide](migrations/0.8.0.md) lists the breaking changes of
0.8.0. 0.8.4 adds more; see the [changelog](../CHANGELOG.md). The
[0.8.6 migration guide](migrations/0.8.6.md) lists the breaking changes of
0.8.6.
Neither published 0.7.x artifacts nor earlier candidates qualify this tree;
their records are historical (see the [changelog](../CHANGELOG.md) and the
[v0.7.3 native verification record](release-verification-v0.7.3.md)). This
contract is not a stable API freeze. A passing host test of a Git pin is
integration evidence, not release qualification.

## Getting the crate

| Integrator profile | Dependency | What you get |
| --- | --- | --- |
| Full pipeline in-process (EDR, security tool) | `telltale-core` | The supported facade: discover → native acquisition → canonical detection. |
| Consume or emit Telltale events (backend, analytics) | `telltale-schema` | Event model, redaction, risk thresholds, and `Event3Record` for strict terminal Event 3 consumption. |
| Evaluate the rule language inline (proxy, gateway) | `telltale-rules` | I/O-free YAML rule parsing, validation, policy merge, and regex evaluation. |
| Discover local AI tools without acquiring sessions | `telltale-discover` | Independent tool inventory and descriptor-driven filesystem discovery; no detection engine or SQLite/network dependency. |
| Discover and acquire supported agent session stores | `telltale-sources` | Supported-source registry, compatibility discovery entry points, canonical acquisition and legacy install inventory. |

Filesystem traversal, source-root resolution and project-root configuration live
in `telltale-discover`. Existing facade and `telltale-sources` discovery imports
retain their interfaces and pass the same supported-source registry. The broader
inventory catalog does not register acquisition adapters or expand detection
coverage. Inventory is independent of token counters.

The crates are not on crates.io yet. Depend on `telltale-core` from Git and pin
a revision, not a branch; update the pin deliberately and rerun your tests. See
[versioning](versioning.md), the [0.7.0 migration guide](migrations/0.7.0.md),
the [0.8.0 migration guide](migrations/0.8.0.md) and the
[changelog](../CHANGELOG.md) before upgrading.

```toml
[dependencies]
telltale-core = { git = "https://github.com/Dark-Roast-Cyber/telltale", rev = "<commit>" }
```

`telltale-core` enables no feature by default (`default = []`).

Optional features:

- `opencode-sqlite`: [SQLite acquisition](#opencode-acquisition) for OpenCode and OpenClaw.
  The default normal dependency graph has no `rusqlite` and no `ruzstd`.
- `local-event-feed`: `LocalEventFeed` and its types, with `PathProfile` and
  `PathDefaults`; see
  [telemetry output](telemetry-output.md#runtime-neutral-local-journal-polling).
- `hooks-record-feed` (unstable): `HooksRecordFeed` and its types; see
  [Hooks record feed](#hooks-record-feed).
- `investigation` (unstable): the `investigation` module; see
  [contextual investigation](#contextual-investigation).
- `cli-seams` (not an API): makes the seams the `telltale` executable shares
  public. A host never enables it.
- `hooks` (not an API): `telltale_core::hooks`, the pre-execution runtime behind
  `telltale hooks` (see [Telltale Hooks](hooks/README.md)). It writes per-session
  journals and telemetry JSONL and can start a long-lived local evaluator.
  It takes typed configuration values; the CLI reads the `hooks:` settings
  section. It also enables the `hook-journal` feature of
  `telltale-sources` and `telltale-detect`, which compiles the host-fed
  hook-journal identity of every client (`<client name>.hooks`, for example
  `claude.hooks`); they are never discovered or listed, and without them
  acquisition reports `CapabilityNotCompiled`. It serves the `telltale` CLI
  and is not a supported embedding API. With it on, the library still reads
  no environment and prints nothing: the caller fills `Config::environment`
  (`HooksEnvironment`, including the temporary directory) and supplies
  diagnostics and the evaluator's process handling (exit, abort and Unix
  termination cleanup); the library installs no signal handler and changes
  no working directory.

Cargo features are additive, so another consumer in the same build can enable
them through feature unification.

> **Crates.io name warning:** the crates.io package named `telltale` is an
> unrelated session-types crate. Do not use it for Telltale integrations.

Consumers that already import `telltale::Pipeline` can alias the package during
migration: `telltale = { package = "telltale-core", git = "…", rev = "<commit>" }`.

Gates: `make embedding-contract-check` tests eight feature combinations
(each optional feature, including `local-event-feed` alone and
`hooks-record-feed` with `investigation`), fails if a consumer resolves
`cli-seams`, and is part of `ci-local`. `make clippy` also lints
`telltale-core` alone with no default features and with all features. `make embedding-msrv-check` runs the same combinations on the
embedding crates' declared `rust-version` (Rust 1.89.0), which CI checks on Linux
and Windows, and on macOS after merging to `main`; it is not a CLI MSRV promise. `make semver-check` compares
the supported API, including every root name in the
[supported item index](#supported-item-index), with a reviewed baseline (see
[API compatibility check](versioning.md#api-compatibility-check)). External coverage lives in
[`tests/embedding-consumer`](../tests/embedding-consumer/tests).

## Quick start

```rust
use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError};

fn main() -> Result<(), PipelineError> {
    // Bundled default rules. Build once and reuse: canonical semantics compile here.
    let pipeline = Pipeline::builder().build()?;
    let mut options = DetailedEvaluationOptions::default();
    // The CLI has this on by default, the library does not.
    options.process_chain = true;
    for scan in pipeline.scan_root_detailed(std::path::Path::new("tests/fixtures/session_stores"), &options)? {
        if let Some(failure) = scan.failure() {
            eprintln!("{}: {}", scan.source.source_id, failure.code());
            continue;
        }
        for action in &scan.action_findings {
            println!("{} {} {}", action.stage().as_str(), action.severity().as_str(), action.promotion_score());
        }
    }
    Ok(())
}
```

A compile-tested example lives at `crates/telltale/examples/embed_scan.rs`
(`cargo run -p telltale-core --example embed_scan -- <session-root>`; use a
synthetic fixture root). A host that scans more than once needs [more](#a-hosts-loop).

The builder shares the CLI's rule content, policy, and evaluation
semantics: bundled core rules plus the embedded community package
(`telltale.community`) by default. One default differs: the CLI finds process chains,
and a library scan only with `process_chain = true`. Without it a host misses what the
bundled process pack finds, and nothing in the result says so. Setting it changes the
semantic identity, and with it every delivery key. The builder accepts document and package strings, not
filesystem paths, and resolves them with the CLI's own
[tier resolution](install.md#local-rule-policy-and-allowlist-config); see
[replacing rule content](#replacing-rule-content) for the organization and
override inputs:

```rust
let pipeline = Pipeline::builder()
    .rule_package(package_yaml)            // additive, like rule-packages.d
    .organization_rules_document(org_yaml) // replaces same ID, like organization-rules.d
    .rules_document(custom_yaml)           // additive, like --rules
    .override_document(override_yaml)      // enabled/score, like overrides.d
    .policy_document(policy_yaml)          // enable/disable, like --policy
    .build()?;
// .without_community_rules() mirrors --no-community-rules.
// .without_bundled_defaults() mirrors --no-default-rules: it drops core rules
// and the embedded community snapshot; supplied packages still load. With no
// content left, build() fails with PipelineError::InvalidConfiguration. Content
// and policy that leave no effective rule fail with PipelineError::EmptyRuleSet,
// even if scans enable process_chain (build() cannot know that).
```

A supplied package with ID `telltale.community` replaces the embedded snapshot
as a whole, so a host that distributes rule content can deliver a newer verified
community release, or its own namespaced packages, without a Telltale upgrade.
`Pipeline::rule_packages()` returns each compiled package's ID, version, content
SHA-256, and whether it is the embedded snapshot, for inventory and provenance
reporting. Package validation lives in `telltale_rules::package`
(`RulePackage::parse`, `resolve_rule_packages`).

What an embedder inherits:

- **No environment, printing or process control.** Telltale libraries read no
  environment variable, `settings.d` or
  [operational settings](install.md#operational-settings), print nothing,
  install no signal handler, change no working directory and never exit or
  abort the process; the CLI resolves its settings and environment and
  passes values in. This is the scope of the isolation, not a sandbox: a
  relative path a host passes, such as a `DiscoveryRoot` of `.`, resolves
  against the process's current directory, so a host that needs isolation
  passes absolute paths. The opt-in `hooks` feature, which is not an API,
  keeps process-wide state of its own: a host build identity set once per
  process and a process-local record-ID counter. It also reads its
  executable's path, to identify and start its evaluator, and the current
  directory, to make a relative configured path absolute. A `Pipeline` neither
  shares nor depends on any of it. Event 3 severity bands are per pipeline:
  `RiskThresholds::default()` (20/50/70/90) unless the host sets
  `PipelineBuilder::risk_thresholds`, validated at build time
  (`PipelineError::InvalidRiskThresholds`). How a session event adds up its
  matches is per pipeline too: `PipelineBuilder::session_scoring`
  ([related-step scoring](detection-model.md#related-step-scoring)). Pipelines
  with different bands or roots can run concurrently in one process. Regex caches belong to one
  rule build. `ProducerProvenanceOptions::default()` holds compiled defaults.
- **Explicit roots.** Discovery takes a `DiscoveryRoot`: a directory (any
  `&Path`; `.` is the current directory) or a `ProfileRoots` with the home
  directory and the relocation and override settings the host chooses to
  honor (`profile_setting_names()` lists them). Only an absolute profile home
  anchors trust; with an empty or relative home, every link on a source path
  is refused. Default log and state paths
  take `PathDefaults`, install inventory an `InstallInventoryContext`, and
  project configuration explicit paths and a home.

- **Redaction stays on.** Evidence carries redacted excerpts and hashes; raw
  transcripts never appear. Do not log raw session content around the pipeline;
  see the [privacy model](privacy-model.md). `Display` and `Debug` of errors, sources,
  discovery roots, results and events are fit for logs: they leave paths and rejected
  input out, and show each session ID by its hash. The fields hold the exact values.
- **Deterministic, offline evaluation.** No network access at scan time; rules,
  scoring, response metadata, and timeline anchors are deterministic.
- **Vendor-neutral events.** Envelope formatting (Splunk HEC, Elastic bulk)
  belongs at the host's transport boundary.

## A host's loop

This is the whole order of one cycle. The example
[`reference_host.rs`](../crates/telltale/examples/reference_host.rs) does it with one
SQLite database. A test ends that host each time it is at a step and starts it again: it
then has stored exactly what a host has that was not ended. Another compares its findings
with those of `telltale scan`.

1. **Build once.** One `Pipeline` for the life of the process, with
   `process_chain = true` to find what the CLI finds.
2. **List** with `discover_sources`. If it fails, take `discover_sources_best_effort`,
   note the listing as incomplete, and take no source for deleted. Spell the root the
   same way each time: tokens and source-bound keys rest on the exact path.
3. **Check the rules.** Where a stored token was made with another semantic identity,
   plan a second reading; see [replacing rule content](#replacing-rule-content).
4. **Scan** each source with `scan_source_resuming_controlled`, the stored token, and a
   deadline. Without a stored token take `ResumeToken::from_earliest(&source)`, or `None`
   to begin with [the newest messages](#reading-a-store-for-the-first-time) only. Session
   files take no token and are read whole.
5. **On a failure**, store nothing and keep the token. `retry()` says when to scan again.
   After `ResumeRegressed`, scan without the token and report a gap. A scan that was
   [interrupted](#bounded-work) is no failure: store what it has, and give the source
   more time in the next cycle, or it stops at the same place for ever. Read such sources
   last.
6. **Store, in one transaction** that takes the write lock first:
   1. For each of `action_records_v2()`, in order: `check_delivered`, then the finding,
      then its `entries()`; see [host wire](#host-wire-and-durable-handoff). On `More`
      keep the record beside the earlier ones of the finding: it can lack what they have,
      and an alert should show the record it was made from.
   2. The session events, if you keep them. Their IDs are new in each scan and they
      describe the session as that scan saw it, so replace the one with the same source,
      session, type and rules. Alert on actions, not on these: a session rule can count
      what no single action shows, such as any use of a shell. To show an alert with the
      session event of its scan, store a copy of that event with the alert's record: a
      record's `session_event_id` names an event of its own scan only, and the next scan
      replaces the snapshot.
   3. The token that `resume_token_to_store(began)` gives, with its semantic identity and
      `began`: the time of the clock before the first scan of this source in this cycle,
      not before each one; see [positions and the clock](#positions-and-the-clock).
7. **Go on at once** with `resume_token()`, not with the stored one, while
   `backlog_unfinished()`. Not after an interrupted scan: it gives back the token it
   began with, so it would stop at the same place. Leave that source for the next cycle.
8. **Deliver** what the transaction stored, from the database, not from the scan.
9. **Report** in each cycle every source that failed, was interrupted, or whose position
   could not be used or stored. Nothing else says that it is not watched as it should be.

A host that is killed before the commit scans the same again, and one that is killed after
it finds the same actions known.

The example does not do the following. Decide on each for your host:

- It does not deliver. The table `alert` is what a sender would work off; see
  [durable handoff](#host-wire-and-durable-handoff) for bounds, retries and receipts.
- It keeps only the latest session events, not those behind an earlier alert.
- It deletes nothing: records, keys and the state of sources that are gone stay.
- It tries a failed source again in each cycle, whatever `retry()` says, and reads one
  source after the other.
- It does not repair a position that it reports as `position_kept`.
- It does not list `quarantined()`, `bounded_units()` and `omissions()`, which say what a
  successful scan left out.
- It can miss a chain that began long before the call that completes it, see the
  [limits](opencode-live-ingestion.md#chains-that-began-before-the-overlap).

Scans are synchronous and can take seconds: keep them off the threads of an async
runtime. `Pipeline`, scans, tokens and errors are `Send + Sync`, so several threads can
scan with one pipeline. Let one at a time work on a source, from reading its token to
storing the next.

## Detailed action scanning

This is the action API. Rule IDs, scores, evidence, and context are produced by
one authoritative canonical path (`DetectorResult -> Signal -> Finding`), not a
second detector or an Event 3 conversion loop.

### Scan methods

- `scan_sources_detailed(&sources, &options)` scans exactly the supplied `Source`
  values, with no discovery. Caller-created sources and paths stay host data.
- `scan_root_detailed(root, &options)` completes checked discovery first, then
  scans every discovered source. Discovery helpers (`discover_sources`,
  `discover_sources_best_effort`, `discover_watch_roots_for_clients`,
  `DiscoveryError`) are re-exported at the root. Watch roots are discovery
  inputs, not a watcher. A best-effort listing skips what it cannot read and
  does not say what it skipped, so it is incomplete by definition: a host
  that needs to know whether a listing is complete calls `discover_sources`
  first and treats its failure as "incomplete", never as a source having
  vanished.
- Each `SourceScan` also carries the session-scoped Event 3 projection in
  `events`. With default options it is what the event-only `scan_sources` and
  `scan_root` returned before 0.8.6 removed them.
- `scan_sessions(&sources)` returns that session projection without action
  evaluation; see [session-only scans](#session-only-scans).
- Each returns one `SourceScan` per source. Scans are stateless: they do not
  watch, debounce, backfill, persist seen state, cursors, or baselines, or deliver
  anything. One observation clock covers the batch.
- `build()` compiles canonical semantics once; keep one long-lived `Pipeline`.
  Rule content that loads but that canonical compilation rejects fails
  `build()` with `Compilation`, so a built `Pipeline` can always scan.
- `DetailedEvaluationOptions` holds `context` (same-pass context),
  `linked_download_score` (0–100), `process_chain`, which opts into the
  bundled process pack in the same pass, never a second pass or a replay, and
  `chains_need_results`, for a host that evaluates calls before they run. A
  chain's first step completes the chain once; with this option a call that has no
  result, or one that reports an error, leaves the step for a later call, so a
  stopped call that is tried again completes the chain again. A chain with
  `within_calls` leaves its first step for every call within that distance.
  Process chains follow the same rule: a repeat within the suppression window, or of
  a correlation, is reported unless the same command finished without an error before.
  A result counts for the last call before it with its call ID, so a stopped call does
  not finish with a later one that uses its ID again. Where two calls ask under one ID
  before a result comes, neither counts as finished. A result also counts only for
  what comes after it: of two calls with one command that run at the same time, both
  are reported.
  `ActionFinding::repeated_chain_points` is then the part of a score that a host
  leaves out of a session's total, so that repeats count once. The option changes the
  action findings and, with `process_chain`, the session's process-chain events: each
  repeat it reports is one more event with the full score of its rule. Other session events
  and the session's rule score do not change.
  `set_apart` names rules that a host records and does not act on. They match, score and
  complete chains as before. `ActionFinding::remainder` then says what an action comes to
  without them: its score, the repeated part of it, and the rules and chains left out. A
  chain that such a rule completed is reported again, as a repeat, for a later action that
  completes it without the rule, and the semantic identity depends on the names. An empty
  set changes nothing. There is no custom process pack, process-rule YAML, baseline, general cursor, or event
  allowlist API; rule policy controls rule enablement, not event allowlisting.

### Bounded work

Scheduling stays with the host. To bound one call in time or stop it, pass a
`ScanControl` to `scan_sources_controlled(&sources, &options, &control)`,
`scan_root_controlled(root, &options, &control)` or
`scan_source_resuming_controlled(&source, resume, &options, &control)`.
`ScanControl::new()` sets nothing and behaves exactly like the detailed scan;
`with_deadline(Instant)` adds a monotonic deadline and
`with_cancellation(Arc<AtomicBool>)` a flag the host keeps and sets from any
thread. Cancellation wins when both apply.

```rust
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::{Duration, Instant};
use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError, ScanControl, Source};

fn scan(pipeline: &Pipeline, sources: &[Source]) -> Result<(), PipelineError> {
    let cancel = Arc::new(AtomicBool::new(false));
    let control = ScanControl::new()
        .with_deadline(Instant::now() + Duration::from_secs(5))
        .with_cancellation(Arc::clone(&cancel));
    let batch = pipeline.scan_sources_controlled(
        sources,
        &DetailedEvaluationOptions::default(),
        &control,
    )?;
    for scan in &batch.scans {
        if let Some(stop) = scan.interruption() {
            eprintln!("{} stopped: {}", scan.source.source_id, stop.code());
        }
    }
    if let Some(stop) = batch.stopped {
        eprintln!("{stop}: {} sources not started", batch.not_started.len());
    }
    Ok(())
}
```

- Control is cooperative. It is checked before a batch looks at the size of each
  source, before each source is scanned, between evaluated sessions, and while
  evaluation charges its work budget. One bounded read (a session file, or one
  OpenCode window), discovery, and the projection of finished sessions always
  complete, and a blocked OS read can outlast a deadline. A scan waits for a store that
  another process has locked for up to five seconds, but at most half of the time left. Reading a [file over 128 MiB](#large-files) stops at the next record.
- A batch scans files over 128 MiB last, so a deadline costs the other sources
  nothing. `scans` and `not_started` keep the order of the input. Large files are
  read in that order too, so one that never finishes in time leaves those after it
  in `not_started` each time. Change their order from call to call, or give such a
  file a call of its own.
- A stop is not an error. `ControlledScan` holds `scans` (finished sources and
  at most one interrupted source, which need not be the last), `stopped`
  (`Some(ScanStop)` when the batch stopped early, even before its first source) and
  `not_started`
  (sources nothing was read from, in input order; a batch that was stopped before it
  began did not look at their files either). Option, clock and
  discovery errors are returned before control is checked, and genuine source
  failures are reported as usual.
- `SourceScan::interruption()` marks an interrupted source. It reports only
  finalized work: sessions evaluated before the stop keep their findings and
  events, and unfinished sessions report nothing. A [large file](#large-files)
  stopped while it is read reports nothing, because its sessions are finished only
  at its end. `coverage()` is `Partial`,
  `completion` is `VisibilityLimited` with `VisibilityLimit::Cancelled`
  (`scan_cancelled`) or `DeadlineExceeded` (`scan_deadline_exceeded`), and no
  action finding keeps a replay identity, since its uniqueness across the
  source is unproven. `check_delivered` recognizes the replayed work.
- If the finished sessions of an interrupted source cannot be finalized (their
  projection exceeds retained capacity, or the work budget ran out), the
  source still reports the stop, with no findings or events, rather than a
  failure, and no smaller window is read or row quarantined. When an
  OpenCode window genuinely exceeds capacity, control is checked again
  before the smaller window or quarantine re-read; a stop there reports the
  same way, with nothing more read. Failures that do not depend on the stop,
  such as an unreadable source, are reported as failures. A controlled scan
  that was not stopped fails over capacity exactly as the detailed scan
  does, with `SourceScanFailure::capacity_exceeded()`, so `scan_sessions`
  remains its fallback; a stopped source is not a capacity failure, so retry
  it with more time instead. `scan_sessions` takes no `ScanControl`: it reads
  the whole source again with no deadline or cancellation, so budget for it
  outside the controlled call.
- An interrupted scan never advances a resume token: it returns the token it
  resumed from, or none after a bootstrap read, so the next scan re-reads and
  re-evaluates the interrupted work. Findings from sessions that finished
  before the stop come back again: `check_delivered` recognizes them, also
  without the replay identities that interrupted scans lack. Quarantined and bounded units
  of the re-read selection are reported again too.
- A deadline too short for one source makes no progress: every retry stops at
  the same place with the same token. When a source is interrupted again
  without new findings or a new token, increase its deadline (for example,
  double it up to a host limit) or scan it without control. Nothing in the
  library retries or extends a deadline.
- Library scan paths write nothing to stderr, on success or failure.

### Source outcome

`SourceScan` has public fields `source`, `events`,
`action_findings`, `semantic_provenance`, and `completion`, plus accessors:

- `failure()` is `Some(SourceScanFailure)` exactly when the source failed. It
  carries `stage()`, an optional `acquisition_error()`, the Event 3 `code()`
  and, for every stage but acquisition, the closed reason `processing_code()`:
  `canonical_invalid_source`, `canonical_duplicate_observation`,
  `canonical_processing_bounds`, `canonical_evaluation_failed` or
  `event3_projection_failed`. The set may grow, so keep a fallback. Debug
  renders closed codes only. A failed source has exactly one `scanner_error`
  event, no findings, and `None` for
  `completion`, `coverage()`, and `semantic_provenance`. There is no partial
  success. Match on `failure()`, not on `event_type` strings.
  `capacity_exceeded()` is true when evaluation or projection exceeded a
  per-source capacity (`canonical_processing_bounds` at the `Evaluation` or
  `Projection` stage); see [session-only scans](#session-only-scans).
  `retry()` tells when another scan of the source can help:

  | `SourceRetry` | Meaning |
  | --- | --- |
  | `Soon` | It may pass by itself, such as a lock: try again, with a growing pause. |
  | `AfterChange` | The same scan fails again until the file, its permissions or the store change. |
  | `NotAsAsked` | The source value, its resume token or this build is wrong for it. Another try does not help. |

  `unreadable()` says why a source could not be read at all: `Locked`, `Missing`,
  `PermissionDenied`, `NotRegular` or `Other`, which is an I/O error that may pass:
  `retry()` is `Soon` for it. `acquisition_error()` says `SourceRead` for a lock and a
  permission, and is `None` where the path itself could not be resolved. Both have a
  `code()` for logs. A failed source gives no resume token: keep the one you have.
- `coverage()` is `WholeSource` or `Partial` for a successful source. `Partial`
  means a bounded selection or quarantined native units left some source evidence
  unevaluated. No findings is not a clean bill of health for excluded evidence;
  a later bounded scan may not select an earlier action. Coverage is acquisition
  scope, separate from rule visibility and failed-source atomicity.
- `completion` is the closed `EvaluationCompletion` enum: `Complete` or
  `VisibilityLimited`; match variants, not Debug text. `visibility_limits()`
  names the reasons as non-exhaustive `VisibilityLimit` values with stable
  `as_str()` codes, and `VisibilityLimited` holds exactly when that set is
  non-empty. Ordinary bundled scans of timed, session-scoped sources are
  `Complete`: the Rule v1 `url` target reads URL-keyed tool arguments (see
  [Rule v1 URL target](#rule-v1-url-target)). Limits come from the source or
  options, such as missing session identity, a detector that could not evaluate
  an input, or process-chain evaluation over tool calls without source time,
  or a stop under [scan control](#bounded-work).
  Limited evaluation still returns its successful findings.
- `resume_token()` is a position to resume a resumable source from; see
  [resuming OpenCode scans](#resuming-opencode-scans).
- `quarantined()` lists native units a successful scan excluded, as
  `QuarantinedUnit` coordinates (session, native ID, source sequence, code and,
  when the bound reports one, bound context) without content. A unit is
  excluded for an unsupported shape or an oversized or invalid value of its own.
  A unit with an `unusable_…` code was evaluated, without the call id, tool name,
  session id, entry id, model value or content the code names. Of a message over
  a bound or with an unknown content part, what can be read by itself, such as
  its tool calls, was evaluated.
  Session and native IDs are exact, so that you can find the unit, and untrusted: a
  source can write anything into them, also a credential. The `Debug` text of
  `QuarantinedUnit` and `BoundedUnit` shows each as a hash, such as `[session:…]`. Do
  not put the fields themselves into logs or a UI.
  Every session source supports native-unit quarantine; see the source-specific notes in
  [session sources](session-sources.md). OpenCode v2 also reports
  `evaluation_capacity_exceeded` when even the smallest window of rows exceeds
  [evaluation capacity](#source-size), and any source does for observations it
  had [no work left to evaluate](#busy-sources), or whose session is past the
  number evaluated: those were scored in part or not at all, and are listed by
  session and source sequence, without a native ID where the source has none.
  [Large files](#large-files) have codes of their own.
  Only OpenCode returns progress covering quarantined units; other units in its
  selected window were evaluated. Claude quarantine does not add a progress or
  resume mechanism.
- `bounded_units()` lists native units a successful scan evaluated with an
  over-bound tool argument or result value replaced, as `BoundedUnit`
  coordinates (session, native ID, source sequence, target and bound
  dimension) without content: one entry per unit, field and bound. The
  unit's other values were evaluated; nothing is derived from the replaced
  value, and coverage is `Partial`. A message, a failure that is not a value
  bound, and any hook-journal unit are quarantined instead. A
  `ToolObservation` built by hand carries the authored text fields it holds
  with `with_argument_text`; the bounded converters
  (`JsonValue::try_from_source_tool_arguments_bounded`,
  `try_from_source_tool_result_bounded`) return the replaced value with its
  `BoundedValue` list, which the observation emits as `tool.bounded_values`
  only when it is not empty. `ToolObservation::with_fitted_values` replaces
  values of a converted call's arguments and result until both fit a fixed
  allowance, `with_values_fitted_to` until they fit the room the observation
  leaves them (`ObservationError::tool_value_room`), and `with_replaced_values`
  replaces both whole; each records its replacements the same way. Arguments
  replaced whole because they hold too many replacements or members are `null` in `tool.arguments`, as before, but the call keeps the
  members that name its command, paths and URLs and its declared text
  (`with_operands_of`, `arguments_or_operands`), and rules read those. A
  result replaced whole that is a list of content blocks is `null` in
  `tool.result` too, and the call keeps text of its blocks
  (`with_result_text_of`, `result_or_text`), which rules read. At most 64 KiB of
  text is kept, less where the observation has less room, each block's text
  whole or not at all. A rule that finds nothing in it is not evaluated.
  Of one text over 64 KiB, the built-in sources keep whole lines from both ends
  (`with_result_ends_of`), always with `withholds_result`. They count in
  `retained_byte_len`, but not in `bounded_byte_len`, which source bounds go by.
  What is kept can hold the value of a secret whose name is gone. Rules read it
  all the same. To show it, take
  `shown_result`: it gives the marker `[redacted]` where `withholds_result`, which is
  where it is not certain that redaction hides without the lost text all that it
  hides with it (see [cut results](privacy-model.md#cut-results)). Only
  `with_result_text_of` finds that out: a host that builds a cut result with
  `with_result` alone gets `false`, so call it after `with_result`. A
  searchable text over its own bound is omitted before the values are
  fitted or replaced whole (`with_bounded_searchable_arguments`,
  `with_bounded_searchable_result`); values within their own bounds are kept
  unless the cap on recorded replacements is reached. Its
  entry and `BoundedUnit` carry the target `SearchableArguments` or
  `SearchableResult`, and a rule condition that reads an omitted searchable
  text is not evaluated for that call (insufficient visibility).
- `omissions()` counts what a scan matched but does not show, as
  `OutputOmissions`: `evidence_matches`, `action_records`, `process_events`,
  `shortened_action_records` and `unlinked_action_records`. `unread_observations`
  counts what it did not read for actions, and `activity` tells that activity events
  are missing. See [busy sources](#busy-sources).

### Source size

A JSONL session source (Claude Code, Codex, Copilot session events, OpenClaw, Qwen) of up to 64 MiB
(`MAX_SCALED_SOURCE_BYTES`) is evaluated whole. Its per-source bounds scale with
the bytes read: each is its floor per MiB, never below the floor, and stops
growing at 64 MiB. The floors are 256 MiB of evaluation byte visits, 65,536 observations,
8 MiB of canonical retention, 100,000 native units, 4,096 retained or projection
items and 4 MiB of compatibility text. Limits on one value, such as a record's
8 MiB or a retained string's 4,096 bytes, do not scale. OpenCode windows keep
the floors.

A record, an OpenCode message or a source over its canonical retention is read
again with less of its calls' values, those of the largest records first: the
long text of tools that the client's table does not list, and then more where that
is not enough.
Each replacement is recorded and reported as a `BoundedUnit`, and only a record that
still does not fit is quarantined (`unbounded_value`).

- A larger source keeps the 64 MiB bounds. Up to 128 MiB its observations are
  held together while it is evaluated. Beyond that see
  [large files](#large-files). In a source of any size a record over 8 MiB is
  left out and listed as `unreadable_record`.
- Cost grows linearly with size. On synthetic sessions it was about 80 byte
  visits per input byte (about 100 with process-chain detections) and 5 MiB/s.
  The whole source is re-evaluated on every scan, so throttle rescans of large,
  growing sources.
- Memory is not bounded by these limits, except that at most 4,096 sessions of a
  source are [evaluated](#busy-sources). It follows the number of records and calls more
  than the size: many tiny ones take the most. Peaks on synthetic files:

  | File | Scan | `read_session_records` |
  | --- | --- | --- |
  | 64 MiB, one ordinary workload | 939 MiB, about 15 times its size | |
  | 63 MiB, long calls of listed tools | 1.7 GB | |
  | 51 MiB, 150,000 calls that all match | 1.9 GB, about 35 times | |
  | 120 MiB, 919,271 messages of one letter | 2.6 GB, about 20 times | 4.0 GB, about 30 times |
  | 120 MiB, 40 tiny tool calls in each line, 2.3 million in all | 8.9 GB, about 70 times | 12.4 GB, about 100 times |
  | 130 MiB, the same lines, read [in parts](#large-files) | 0.41 GB | |

  The last three were measured on 2026-12-30, one run each. The files are made up, and
  nothing says that no other file takes more.
- To limit memory, set `PipelineBuilder::max_source_bytes`: a scan does not read a larger
  session file, which then fails with `BoundedSourceRead(LimitExceeded)`. That also leaves
  out files over 128 MiB, which take less. To read untrusted files of any shape, scan in a
  process of its own with a memory limit, so that only this process ends. A pipeline
  evaluates the sources of one call one after another, so peaks add up only across calls
  that a host runs at once. The CLI can defer JSONL sources over a configured size
  ([`scan.max_source_bytes`](install.md#source-admission)).
- A session's Event 3 detection event must still serialize within 1 MiB
  (`EVENT3_MAX_INPUT_BYTES`). It carries two evidence items per retained match.
  When they do not fit, the event keeps every timeline anchor and the evidence
  of the earliest occurrences that fits, and adds one item per rule that lost
  evidence: `{"field": "evidence_omitted", "redacted_value": "<omitted item
  count>", "rule_id": "<rule>"}` (`EVIDENCE_OMITTED_FIELD`), without a hash.
  Rules, scores, risk and action records are unchanged, and an event that fits
  is unchanged. If the anchors alone exceed 1 MiB (about 6,000 matched
  occurrences in one session, at about 170 bytes per anchor), the event drops
  anchors together with their evidence, as below.

### Large files

A Claude, Codex, OpenClaw JSONL, Qwen or Pi session file over 128 MiB is
evaluated while it is read, and its observations are not kept. Damaged records
are handled, and rules, scores, chains and the evidence shown are decided, as for
a smaller file and by the same code. Copilot session events over 128 MiB still fail. No setting is needed up to
512 MiB. `PipelineBuilder::max_source_bytes(134_217_728)` keeps the former
limit: a larger file is then not read and fails with
`BoundedSourceRead(LimitExceeded)`, as before. In the CLI,
[`scan.max_source_bytes`](install.md#source-admission) defers it instead.

What differs from a smaller file:

- By default at most the first 512 MiB are read. A larger file is then reported
  as read in part, so set the limit to more, up to 1 GiB, if a session grows
  past it. At most 8,388,608 records and as many observations are read.
- Results Claude Code saved in files of their own count toward that limit and
  toward the work below. Once the limit is used up, the notice in the session and
  its preview are evaluated instead of such a file, which is not reported.
- Its evaluation work grows on with its size, by 128 MiB of
  [charges](#busy-sources) per MiB read, so that its last records are evaluated
  like its first. The other bounds stay at those of 64 MiB. Actions take from this
  work while the file is read, so if it runs out, the rules read fewer calls than in
  a smaller file with the same records. The calls not read are reported, and are
  still [read for their actions](#busy-sources) within bounds of their own.
- What was read is evaluated also when the rest of the file was not. `quarantined()`
  then ends with `source_ceiling_exceeded` (everything from this position on was not
  read) or `source_read_interrupted` (reading failed at this position). That entry is
  the last one also when records are not named or sessions are left out. A CLI scan
  reports the `large_source_incomplete` warning for such a file, and
  `--fail-on-source-errors` exits 3.
- `quarantined()` lists the first 65,536 records that cannot be read or are damaged.
  Of those after them it lists the first with each code and the first of each session,
  up to 4,096 sessions, and counts the others: `unread_records_not_named`,
  `damaged_records_not_named` and `records_not_named` each stand for as many records
  as their source sequence says. `bounded_units()` holds those of the first
  65,536 entries, and the scan summary counts all of them.
- It is read once, so long text of tools Telltale has no table for is left out while
  it is read: once half of its evaluation work is used, of every later such call. A
  smaller file is read again without that text when it leaves no room to evaluate
  every call. Both list each such call in `bounded_units()`. Commands, patches and
  other text of listed tools are never left out for that.
- Of more than 4,096 sessions the ones written last are evaluated, as in a
  [smaller source](#busy-sources). At most 65,536 calls and messages of the
  others are listed. The sessions are all counted.
- Actions have no session-record link, because the
  [session record reader](#session-records) reads up to 128 MiB. `omissions()` does not
  count that.
- The CLI scan summary has no pre-policy match counts.
- A CLI scan reads such files last, one after the other and the smallest first,
  once the events and state of all other sources are written. If the system ends
  the process for want of memory, only the large files not yet read are lost. A
  host decides the order itself: scan the large files in calls of their own,
  after the others, or in a process of their own.
- The names of the files that commands save and run are held in 640 MiB, with an
  eighth more for runs of a file saved before, and process-chain matches up to
  2,097,152. What comes past that is not held, and its calls are listed with
  `evaluation_capacity_exceeded`. The rules still read them: process chains have
  room of their own, and are not read any more once that is full, or once the file
  used up its work and they took half an allowance of it.
- A file that is held whole keeps up to 4,194,304 process-chain matches and has no
  such stop. So a session that grows past 128 MiB can lose process chains it had
  before. The calls they are missing for are listed like the others.
- Memory and time follow the content more than the size. Measured with the
  release CLI on Linux on synthetic files, of which 500 to 512 MiB were read:

  | File | Evaluated / all records | CPU time | Peak memory |
  | --- | --- | --- | --- |
  | Claude, calls, results and text | 1,009,068 / 1,009,068 | 93 s | 0.7 GiB |
  | Claude, short calls | 2,114,825 / 2,114,825 | 339 s | 1.1 GiB |
  | OpenClaw, every call matches | 3,152,591 / 3,152,591 | 433 s | 1.2 GiB |
  | OpenClaw, calls that form chains | 2,991,329 / 2,991,329 | 915 s | 1.9 GiB |
  | Made to be slow: many process chains in every call | 35,544 / 467,063 | 526 s | 1.9 GiB |
  | Made to be slow: calls with long pipelines | 8,600 / 31,613 | 1,354 s | 0.5 GiB |
  | Made to be slow: very many file names | 10,293 / 31,605 | 1,765 s | 0.5 GiB |

  With the limit set to 1 GiB the two OpenClaw files took 702 s and 2.0 GiB, and
  1,496 s and 3.5 GiB, and were evaluated whole. In each file made to be
  slow the rules still found an attack in the last record. What was not evaluated
  there are calls that were not read for process chains. The last file is the
  slowest known, not an upper limit. On a busy machine the same file took up to 1.7
  times as long. Allow 2 GiB for the default limit. Nothing checks how much memory
  is free. The table is from before calls had [work of their own](#busy-sources) for
  their actions. For six other files, of 200 MiB and dense enough to use up their work,
  that changed CPU time by between 5% less and 29% more, and peak memory hardly. These
  were one run each.
- Evidence and context are kept while the file is read only where they may be
  shown. Once more than 65,536 calls or messages match, a match in the middle of
  the file can turn out to be a step of a chain only after its text was let go.
  It is then counted in `omissions()` as left out or shortened. Rules and scores
  do not depend on it.

### Busy sources

A source can match more often than its retained items and compatibility text
hold, such as a session of a few hundred downloads. Passing those bounds limits
only what it shows: rules, scores, chains and which actions matched still come
from every observation. A source within them is unchanged. Evaluation work is a
bound of its own: past it, scores and chains can lack observations, as told below.

- Evidence: 1,024 matched fields per MiB read (at most 65,536) keep their
  evidence and timeline anchor. A match counts every field it matched in, two
  for most shell calls, so about 512 of those are kept. Every session keeps the
  match or linked chain that contributes most to it. Then the first match of
  each rule and the first completion of each linked chain are kept in the order
  of what the rule or chain contributes, across all sessions: its severity, a
  chain before a rule of the same severity, then its score, for a chain with
  the scores of the rules it links. Then each rule keeps its last match, each
  chain its last completion, and both more from both ends, equally deep. A
  completion is kept with all its steps. An event that leaves out matches shows
  a download that is run with the command that runs it, which other events do
  not name as evidence. A detection event marks what it lost with
  `evidence_omitted`, which counts evidence items;
  `omissions().evidence_matches` counts matches. `completion` stays `Complete`.
- Actions: up to 65,536 keep their record, chosen the same way, and a kept
  action keeps the records of the actions that support it. Where all of them and
  what the source holds take too much memory together, those that contribute least
  are left out. A supporting action can be without its record where that costs more
  than the action's own work, or where a [large file](#large-files) kept no text of it.
  `omissions().action_records` counts all that are left out, and
  `VisibilityLimit::ActionRecordsOmitted` (`action_records_omitted`) marks the
  scan. Once excerpts and context reach 64 MiB, or 4 MiB per MiB read if that is
  more, further records have neither and count as
  `omissions().shortened_action_records`. They keep their coordinate, rules,
  score, destination facts and replay identity.
- Process chains: once their results alone pass the bounds, about 350 for a
  file of up to 1 MiB, 256 per MiB read (at most 16,384) keep their event and
  action record. Every session keeps the most severe one, unless the source ran
  out of work and its call costs more to read again than its share of what is
  left for reporting. Then the first of
  each rule and the correlations are kept by severity and score, a correlation
  always with the detections it combines. Then each rule keeps more from both
  ends. Repeats, scores and correlations are decided from all of them.
  `omissions().process_events` counts the detections without an event, and
  `VisibilityLimit::ProcessEventsOmitted` (`process_events_omitted`) marks the
  scan. An event shows up to 64 further forms of the same match in its call,
  and counts the rest with `evidence_omitted`. Past 65,536 matches per MiB
  read, further calls are reported as not evaluated.
- Evaluation work: every step of an evaluation is charged for the text it reads,
  and a source has an allowance of 256 MiB of such charges per MiB read. Past it,
  scoring goes on with as much again. Reading an observation for its actions and
  building its record then has work of its own, by its size and by how many patterns
  the rules have and what those can read of it. So what other calls cost does not
  decide whether a call is read, nor, in a source of up to 128 MiB, whether a chain of
  actions finds its steps. Records first give up their context, then their excerpts,
  in a larger file both at once. These share a quarter of the allowance that is kept
  for reporting; `omissions().shortened_action_records` counts those that lost
  something by it. An observation that costs more than its own work is not read.
  Measured were nested, quoted and commented commands and scripts of many, with the
  bundled rules, with 100 rules on commands and with a single one: none needed more
  than about two thirds of it.
  `omissions().unread_observations` counts every observation that was not read,
  matched or not, and makes `coverage()` `Partial`: an action that no session
  rule matches, or a chain of actions through it, can be missing without another count.
  No finding keeps a replay identity then, because a call that was not read could
  repeat it.
- Files over 128 MiB: each call has work of its own for its actions there too, and
  what [is held of such a file](#source-size) bounds its records as before. Following
  chains from call to call has a bound that all calls of a session share. Calls past it
  count as not read and have no record. The session rules have half the allowance per
  byte that a file of up to 64 MiB has, so of dense content they read fewer calls. Those
  are listed in `quarantined()`, and are still read for their actions.
- Observations not evaluated: when scoring needs still more, the source is
  partial instead of lost. What was scored is reported, a score can then be lower
  than the whole session would give, and linked chains may be missing. Each
  observation that some rule did not read is listed in `quarantined()` with the
  code `evaluation_capacity_exceeded`, and `coverage()` is `Partial`. A few
  observations with costly text cannot use up what the others need: together they
  get at most half of the second allowance.
- Long text of tools that the client's table does not list: a source that holds arguments of such
  tools over 4 KiB and has no room to evaluate them is evaluated without them,
  and only that second reading is reported, so they cost no other call its
  evaluation. Each such call is a `BoundedUnit`: the rest of it was evaluated. An
  action on one links its record by ordinal alone. Every scan of such a source
  takes longer by the reading that is not kept. That one may use the whole
  allowance, or half of it in a source over 32 MiB. When it leaves no room to
  count the matches that local policy filtered, it is kept and only those counts
  are unavailable. OpenCode windows always have the
  whole allowance. One that is too dense without such text as well is read in
  smaller windows, again with it. Telltale Hooks does not read a journal this
  way.
- Sessions: 4,096 sessions of a source are evaluated, those written last: in a
  session file by their last record, in the OpenClaw agent store by the time of
  their last row. A record without a session counts as one, because it is
  evaluated alone. A session is evaluated whole or not at all. The observations of
  the others are listed in `quarantined()` with `evaluation_capacity_exceeded`,
  and `coverage()` is `Partial`. While a source grows, a session left out now was
  evaluated by earlier scans, unless more than 4,096 were written since the last
  one; the scan then
  [reports that](telemetry-output.md#sources-over-a-limit). A source with no more
  sessions than that is unchanged.
- An OpenCode window that is too dense is first read in smaller windows, which
  show everything. Only the smallest one is limited this way.

What a source that runs out can cost is bounded: twice its allowance for scoring, a
quarter for reporting, and the work that observations have of their own. That grows
with the bytes they hold, counting 64 more for each observation, and with the number of
rule patterns, where one on commands counts three times and one with an exclusion twice
as much. A file over 128 MiB counts 64 more for each observation once again, for its
chains, and for each record. With the bundled rules this work is about 2.5 times the
allowance of as many bytes read. In a source of up to 64 MiB the densest file measured
may so use about 7.6 times its allowance in all. The allowance of a larger one grows
less than its size, to half as much per byte from 128 MiB on, so the same work is a
larger multiple of it. Files made to be costly, all under 64 MiB, used about three times
their allowance, and four times with 50 rules more. What session
rules read of a command beside its text is not charged, and grows with its length alone.
Telltale Hooks does not use the second allowance, and takes no
verdict from a window that leaves out process chains or action records: such a
call is retried with less history and then in pieces, as before.

### Sources that still fail

Any scan, `scan_sessions` and `telltale scan` included, can still lose a source
as a whole, with no findings or detections. Beside a source that the
[limits on its size and records](#source-size) or its reader refuse, that
happens when what is left after the limits above exceeds the source's bounds by
256 MiB, or, with tokenization on, when tokenizing the source alone uses up its
work.

Known limits of these:

- An OpenClaw agent store (`openclaw.sqlite`) is read whole. One with more than
  128 MiB of entries, counted after they are decompressed, fails, and all of its
  sessions with it. [Large files](#large-files) covers session files, not stores.
- A session file of up to 128 MiB fails with `BoundedSourceRead(LimitExceeded)` when it
  holds more than 100,000 records for each MiB read, or more than 100,000 in its first
  MiB. That takes records of about ten bytes. Blank lines are not records.
- `scan_root_detailed` and `scan_root_controlled` fail with
  `PipelineError::Discovery`, and scan nothing, when one directory they look
  through below the root cannot be read. To scan what can be listed, pass the result of
  `discover_sources_best_effort` to `scan_sources_detailed`, and report the listing
  as [incomplete](#scan-methods).

A source that is lost, or evaluated in part, is always reported. Treat it as
unchecked rather than clean: see
[sources over a limit](telemetry-output.md#sources-over-a-limit). In a host,
`failure()`, `quarantined()` and `coverage()` tell it.

Activity and MCP usage events, baselines and session-record links are built
beside the detections and never cost them. `omissions().activity` tells that the
source's activity and MCP usage events are missing, and
`omissions().unlinked_action_records` counts the actions of a source whose links could
not be built. It does not count actions that have no link in the first place: those on a
separate tool result, of a [large file](#large-files), of a source the session record
reader does not support, or whose record that reader cannot reach. Every ordinary scan
can have such actions, so they leave `omissions().is_empty()` true. To find all actions
without a link, look for `session_record_link()` of `None`. Missing
activity or more than 4,096 sessions make coverage partial. The activity events
of a source cover the first 4,096 sessions in it, not the ones evaluated.

### Session-only scans

A detailed scan retains more than the session projection and spends more of the
same evaluation work budget, so a source can still fail it while its session
Event 3 fits. Running out of work is not such a failure: the detailed scan then
[shows less](#busy-sources).

Such a failure is typed: `SourceScanFailure::capacity_exceeded()` is true
exactly when the failed stage is `Evaluation` or `Projection` and the reason is
`canonical_processing_bounds`. For those sources, and only those, a host can
call `Pipeline::scan_sessions(&sources)`:

- It returns one `SourceScan` per source with `events`, `failure()`,
  `coverage()`, `completion`, `quarantined()` and `bounded_units()`, from a
  second, independent read of the source; the store may have changed between
  the reads.
- `action_findings` and the action records are always empty because actions
  were not requested. An empty list is not a clean result, and the session
  events do not stand in for the actions. Record the source as evaluated
  without actions.
- Content that acts only on actions is not evaluated at all: the bundled
  process-chain pack (`process_chain`), action modifiers such as the linked
  download score, and native action profiles. A rule that would match only as
  an action is therefore absent from the session events entirely, and nothing
  in the result records that it was not evaluated.
- `resume_token()` is always `None`, so a resumed detailed scan cannot skip
  actions this call never evaluated.
- It is uncontrolled: it takes no `ScanControl`, so no deadline or
  cancellation bounds the second read.
- The session scan can run out of capacity as well (see
  [sources that still fail](#sources-that-still-fail)), with no partial
  session. Other failures, such as acquisition, are not capacity failures and are not retried this way.

### Rule v1 URL target

The Rule v1 `url` target (`compat.v1.url`) is the URL-keyed top-level string
arguments of a tool call: `url`, `uri`, `href`, and `endpoint`, read from object
arguments or from an argument string that is exactly one JSON object. Command
text and tool results are their own targets and are not copied into `url`, so a
URL in a shell command matches through `command` and a URL in output through
`tool_result`. A tool call without such an argument is an evaluated absence, not
a visibility gap. The action view reads the same keys and also reads command
text as `url`, so an action can match a URL rule that the session detection does
not carry; `session_event_index()` is then `None`.

### Rule v1 tool kind target

The Rule v1 `tool_kind` target (`compat.v1.tool_kind`) is what a tool call does,
whatever harness sent it: `shell`, `file_read`, `file_write`, `web`, `delegate`
or `other`. A call takes the kind its source's tool table declares. A call with
no declaration takes `file_write`, `file_read` or `shell` from the native tool
names detection keeps as its fallback, in any letter case, and any other
undeclared call has no kind: the target is absent, not `other`. A record
that names no tool has no kind, whatever its declaration says. Session
selectors and the action view give the same value. The kind is a rule target
only, not an output field; a rule match on it shows `tool_kind` as the evidence
field like any other target. Bundled rules select on kinds and operands, and
select on `tool_name` only when the rule is about the tool name as text.
`tool_name` stays available to custom rules.

### Action findings

`ActionFinding` values are immutable and constructor-sanitized.

- `coordinate()` identifies the host-facing action group. It equals the anchor's
  canonical `observation_id()` and is distinct from native finding IDs.
- `canonical_findings()` exposes native `Finding` identities, detector, category,
  severity, and optional risk points. `finding_kind()` separates
  `ActionFindingKind::Atomic` from `Correlation`, and
  `supporting_observation_ids()` lists every supporting observation.
- Observed facts are typed: `stage()` is `ObservationStage` (for example
  `ToolProposed` or `ToolExecutionCompleted`), `kind()` is `ObservationFamily`,
  and `severity()` is `Severity`; use `as_str()` for stable labels. A requested or
  proposed tool call is never proof of operating-system execution. Native finding
  kind and `detector_kind()` remain closed string vocabularies until analyzer
  provenance is designed.
- `occurred_at()` is source-reported time only; a missing time is never filled
  with session or scan time.
- `tool_name()` keeps known built-in harness tool names (for example `Bash`,
  `Read`, `WebFetch`) readable; any other name is an opaque terminal identifier.
  Event 3 keeps its terminal identifiers unchanged. To validate a received or
  stored action tool label, check
  `telltale_schema::event::terminal_historical_tool_label(label) == label`.
  `terminal_historical_identifier("tool", …)` re-hashes readable built-in names,
  so it rejects valid action labels.
- `session_event_index()` is the index into the same `SourceScan::events` of
  the Event 3 event projected for this action: the session's Rule v1 detection
  when it carries every rule of a Rule v1 action, or the `process_chain` event
  from the same result (including its dedupe key) for a process-chain action. It
  is `None` when no such event was projected (for example, a suppressed process
  result or an action-only rule match) or the link would be ambiguous. Use it
  instead of matching session identifiers.
- `session_record_link()` is the ordinal, and within a limit also the key, of
  the session record of the tool request the action is on, or `None`; see
  [from an action to its record](#from-an-action-to-its-record).
- `destination_facts()` is `Some` only for an action with an
  `exfil.outbound_upload` finding. Evidence is redacted, so these facts are how
  a host tells an upload to its own artifact host or a local service from one
  to an unknown host; Telltale keeps no trust list and the facts never change
  matching, scores or semantic identities. `destinations` lists up to 16
  sorted, lowercase entries: `host`, `host/seg` or `host/seg/seg` for http,
  https, ws, wss, ftp, ftps, sftp, scp and tftp URLs, and
  `scheme://authority[/seg[/seg]]` for others (`s3://bucket/prefix`). An entry
  never holds a port, userinfo, query or fragment, and is unchanged by the
  evidence sanitizer; loopback destinations are not listed. A path segment is
  kept only when it is a plain name (a short run of name characters with few
  digits) and a fixed point of the sanitizer, so a token family the sanitizer
  does not recognize is not recognized here either: such a segment is listed,
  at the same exposure as evidence text. `complete` is true only when every URL
  in the command was read as a destination of an upload stage, every upload
  stage named one, and nothing could send it elsewhere: a variable, command
  substitution, schemeless destination, proxy, resolve, connect-to, config or
  socket override, proxy credential or tunnel, header file or `Host` or
  `:authority` header, cloud-client profile or `AWS_`, `BOTO_` or `CLOUDSDK_`
  variable, loader variable (`LD_`, `DYLD_`) or `PATH` assignment, unknown or
  abbreviated option, quoting another shell reads
  differently, process substitution, network redirection or pipe into an
  interpreter makes it false, and so does a URL anywhere in the recorded
  command, here-document bodies included, that no upload stage sends to, as does an object-storage endpoint override or a
  client whose destination is configuration (rclone remotes, `az storage`, the
  GitHub CLI). `local_only` is true only when the whole command is one simple
  curl, wget or PowerShell web cmdlet upload, optionally unwrapped from one
  `bash|sh|zsh|dash -c` or `-lc` script and piped into one formatter, each
  named without a path, whose every destination is `localhost`, 127.0.0.0/8,
  `[::1]` or `0.0.0.0` and whose client follows no redirect (a local
  responder can redirect a re-sent body elsewhere): curl without `-L`,
  `--location` or `--location-trusted`, wget with `--max-redirect=0`, a
  cmdlet with `-MaximumRedirection 0`. `localhost` is trusted by name: a
  host whose resolver maps that name elsewhere is outside what the command
  text can show. The facts describe the first hop, the hosts the command
  itself names. A listed host that received the upload can forward it or
  answer with a redirect, as any trusted receiver can, so a followed redirect
  does not clear `complete`; it clears only `local_only`, where the first
  hop is a local responder no trust list covers. Empty `destinations` with
  `complete` therefore does not mean the upload stayed on the machine: only
  `local_only` says that. Check stored facts with
  `DestinationFacts::is_valid()`, which checks bounds, order, entry structure
  and the sanitizer fixed point, not which segments the producer kept.
- `ActionFinding` and its parts implement `Debug`, `Clone`, and `Eq`, not
  `Serialize`. Its wire forms are `SourceScan::action_records()` and
  `SourceScan::action_records_v2()`; see
  [host wire and durable handoff](#host-wire-and-durable-handoff).

### Scores, chains, and linked downloads

Three scores exist and must stay distinct: native finding risk
(`risk_points()`), the action `promotion_score()` (the sum of the action's
`contributions()`), and the Event 3 session `risk_score`.

- A chain with a declared link (`link: {calls: N}` in rule content) completes
  only when its steps lie within N tool calls of each other, in declared order
  unless the link says `order: any`. It has no time window unless the link sets
  `minutes`, which applies when both steps carry a source time. The catalog
  reports it as `action_link: "within_calls:N"` with `action_within_seconds`
  null, or the link's `minutes` converted to seconds. Every bundled category
  chain except `chain.download_then_execute` declares such a link.
- Each action that completes a chain names it, also a second one of the same kind in the
  session. An Event 3 session detection names a chain once, however often it completed.
  A host that alerts on session events, or reads the CLI's log, can miss the later ones: see
  [a second chain in one session](rule-format.md#a-second-chain-in-one-session).
- A category chain without a declared link is ordered within a 15-minute
  source-time window (`ACTION_CHAIN_WINDOW_SECONDS = 900`,
  `action_within_seconds: 900`). A modifier that names only rule IDs and
  declares no link is a same-action predicate: unordered, with no time window.
- The bundled downloaded-artifact correlation links supported download and
  execution forms. A link needs a literal artifact match, temporal order, and
  source time; unknown or unsupported syntax establishes no link.
- The default action link contribution is 50
  (`DEFAULT_ACTION_DOWNLOAD_LINK_SCORE`); the frozen Event 3 session modifier
  stays 35. `linked_download_score` overrides only the action score.
- Rule-ID-only modifiers remain same-action predicates. Native precision profiles
  apply only to bundled predicates; a custom rule with the same ID uses its own
  matcher, never a hidden override.
- Enabling `process_chain` can add Event 3 events without changing the Event 3
  schema; output equality holds only for equivalent processing configuration.

### Replay identity and semantic provenance

- `replay_identity()` (algorithm version 1) is an optional host dedup aid, not
  authentication, an Event 3 identity, or a cursor. Its framed preimage excludes
  source paths, session IDs, and coordinates and requires source time. It is
  absent without source time or when identical candidates in one acquisition are
  ambiguous; a later duplicate can withdraw a previously present identity.
  Continuation or coordinate rewrite preserves it only when the preimage and
  source time are preserved. Never invent a substitute.
- An action of the process-chain pack never has a replay identity. Its delivery key
  is always the source-bound one, so a copy of it in another source is not recognized.
- `v1` names how the identity is computed, not how a command is read. It covers the
  command as the native action profile reads it, so a new profile can give some calls
  another replay identity without a new version, as profile 6 did for calls with a
  comment or a here-document. The profile notes below say when that is so. A
  `delivery_key` also holds `semantic_identity`, which every new profile changes, so
  this matters only to a host that compares replay identities itself.
- It goes by the call as read without what the client's tool table declares, except for
  a call that holds others and gives no text of its own, such as Codex's
  `multi_tool_use.parallel`: there it covers the calls held, in their order.
- Only what was read is compared. An action keeps its replay identity where part of
  the source was left out: older sessions past the limit, observations passed over, the
  unread end of a file, or rows outside a store window. A candidate there with the same
  identity has the same source time, call ID and input, so it is almost always a copy of
  the same call, which this ID is meant to recognize. Such a source often stays partial,
  and withdrawing the IDs would give every action of it a new `delivery_key` and deliver
  it again. The cost: two calls without a call ID, alike to the same source time, can
  count as one when they are never read together. A scan that was stopped, or that ran
  out of work before it read the actions of all observations, reports no replay
  identities, because the next complete scan gives them.
- Always keep the coordinate fallback, bound to exact source identity:
  identical canonical coordinates do not distinguish stores. No universal
  identity across lossy sources is promised.
- `Pipeline::semantic_provenance(&options)` computes the effective semantic
  identity before acquisition, for comparison with each result's
  `semantic_provenance`. It frames the effective rule fingerprint,
  `ACTION_SEMANTICS_VERSION`, the native action profile version,
  `REPLAY_ALGORITHM_VERSION`, the effective linked download score, and the
  `process_chain` and `chains_need_results` switches. It does not cover context options, host path
  resolution, binary identity, or per-event attestation; bind the binary or
  revision separately. `ProducerProvenanceManifestV1` has a different scope; see
  [producer provenance](telemetry-output.md#producer--detector-provenance-manifest).
  Native profile 3 applies credential boundaries and example exclusions to the
  same token; semantic identities change from profile 2, while replay identities
  and Event 3 session semantics remain unchanged. Native profile 4 reads a wget
  flag cluster ending in `-O` (such as `-qO-`) as output to standard output when
  linking downloads, adds the `written_path` field for files a call writes,
  stops counting a shell parameter as a cloud credential read unless the command
  reads paths, and applies declared modifier links; semantic identities change
  from profile 3, and replay identities are unchanged.
  Native profile 5 reads HTTP direction per quote-aware command segment, from
  its command word after leading assignments and wrappers such as `sudo`, `env`,
  `xargs` or `timeout`; a client named as an argument (`git fetch`, `echo curl`)
  is not an invocation. Short flags
  are case-sensitive and may be clustered (`-sX POST`), and curl's short flags
  apply only to curl. `-x` and the SOCKS options are proxies, not methods, and
  their arguments are not target URLs; there is no bare `PUT`. A literal
  loopback-only URL (127.0.0.0/8, `::1` in any textual form, IPv4-mapped
  127.0.0.0/8) is not a download and does not seed download-then-execute links
  unless the segment also has a non-loopback URL or a proxy or reroute flag;
  `localhost` is a name, not a literal IP. `-G` data is a query unless it is read
  from a file. Semantic identities change from profile 4; replay identities are
  unchanged.
  Native profile 6 reads a shell call's stages by shell grammar. Comments supply
  no stage. A here-document body leaves action evaluation only when every command
  it can reach is a known data reader; a pipe into data readers alone runs nothing
  it carries. Each command in a substitution, a shell `-c` script, or an `eval` or
  `trap` script is read on its own as well as in the stage around it. This reading
  is bounded in step with the text's length. A stage that a plain split of the
  comment-blanked text finds also counts, because shells split differently. Rules
  over the whole `command` field also match it with comments blanked and, unless
  segment-scoped,
  with the quotes around its words removed, each inner command's too. Evidence
  always shows the recorded text, and a hit in the unquoted reading has a null
  highlight. A secrets file counts wherever a stage may read it, and a file an input
  redirection opens counts for itself alone; one only written, tested for or printed
  does not, and neither does a search's pattern. A piped download links through each
  command of its pipeline. Semantic identities change from profile 5. Replay
  identities change only for a call that holds a comment or a here-document, which
  this profile can record differently; what the reader finds further inside a stage
  is no part of one.
  Native profile 7 adds the `tool_kind` target to the action view for rules that
  select it; the bundled predicates read as in profile 6, and semantic
  identities change from profile 6 while replay identities do not.
  Native profile 22 reads three things differently. The file a download is saved to is
  named by what the client requests, not by an option's address (`--referer`), and by
  every spelling of `-OutFile`; whether a cmdlet passes its response on is read apart
  from that name. Each curl request between `--next` or `-:` has its own `-G`, and such
  a command's destination facts are never `complete`. Semantic identities change from
  profile 21, and with them every `delivery_key` and delivery alias, also of actions
  that are read as before: a host can be given an action again that it handled. Replay
  identities do not change.
  Action semantics 3 adds the rule scope `recorded_exclusion`: a custom rule with
  it on `command` selects from the quote-free reading (and each inner command's)
  and judges its exclusion on the recorded text, so a separator or quote inside a
  quoted string stays excluded while a word split by quotes is still selected.
  Rules in other scopes and bundled rules are unchanged. Semantic identities
  change from version 2; replay and coordinate identities are unchanged.
  `ActionModifierSemantics::within_calls` reports a declared link's call bound.
- Identity grammar: `semantic:v1:sha256:` or `replay:v1:sha256:` followed by 64
  lowercase hex characters. Unknown future versions are contract evolution, not
  permission to invent a substitute. Golden values are pinned by tests and change
  only with a version bump or, for a replay identity, where a new native profile
  reads a command differently.

### Replacing rule content

Rule content can change without a new Telltale build. A `Pipeline` never
changes after `build()`, so replace it as a whole:

1. Build a new `Pipeline` from the new rule and policy documents.
2. On `Err`, keep the active pipeline. Rejected or empty content
   (`Compilation`, `InvalidConfiguration`, `EmptyRuleSet`) never produces one.
3. On `Ok`, compare `semantic_provenance(&options)` with the active pipeline's,
   then swap. A different identity is a semantic rebaseline; keep admitted
   pending work across it.

An upgrade of Telltale that changes the native action profile is the same case. After
either:

- Every delivery key is new, so `check_delivered` says `New` for actions you have, and
  after that `More` for what an earlier record already said. For both, look for all
  stored records with the same `replay_identity`. It is news if a rule is in none of
  them, or if the severity is above the highest of them: new content can also raise the
  severity of the same rules. Store the new keys with the finding you have. Actions
  without a replay identity, such as all of the process-chain pack, cannot be recognized
  and come once more. One that an [interrupted](#bounded-work) scan gave gets its replay
  identity from a later scan: add it to the stored records then.
- Session files are read whole each time, so the new rules see all of them. A resume
  token stays valid and goes on where it was: the new rules see nothing older than its
  ten-minute overlap, and nothing in the scan says so. Store `identity()` of the
  provenance beside each token. Where it differs, scan the store a second time from
  `ResumeToken::from_earliest` until a scan was not interrupted and its
  `backlog_unfinished()` is `false`, with a position of its own, and keep the old token for what is new. Do not drop the old one: what was
  written since could be missed. The second reading takes in the whole store; from no
  token it would begin with the newest 5,000 messages, and the new rules would not reach
  older ones.

The builder takes the CLI's rule content tiers as text and resolves them with
the same code, so a fleet that runs both can give them the same tuning. In
tier order:

| Input | CLI equivalent | Effect |
| --- | --- | --- |
| bundled core and embedded community rules | defaults | the base content |
| `rule_package` | `rule-packages.d` | adds definitions |
| `organization_rules_document` | `organization-rules.d` | a rule or chain whose ID a lower tier defines replaces it in place and must keep its Rule v2 `id`; other IDs are added |
| `rules_document` | `--rules` | adds definitions; never replaces one |
| `override_document` | `overrides.d` | override v1 entries set a rule's or chain's `enabled` or `score`, in call order, after all content is merged |
| `policy_document` | `policies.d`, `--policy` | applied last |

An ID repeated within one tier, or reused by a tier that only adds, fails. The
builder has no `rules.d` or `ui-rules.d` input: those CLI tiers replace
definitions the same way the organization tier does.

An override entry's `rule_id` names a rule or a chain modifier. By default,
one that names neither fails `build` as an unknown `rule_id`; a host that
distributes one override document across mixed Telltale versions can opt in to
leaving unknown entries out with
`PipelineBuilder::skip_unknown_override_rules(true)` and inspect what was
skipped through `Pipeline::skipped_overrides()`. Each `SkippedOverride` names
the input as `override:<label>` or `override:<n>` and reports the skipped
`rule_id`. Safe IDs stay readable; other IDs become `redacted.<sha256>` markers.
The CLI, whose config roots serve pipelines that carry different rules, leaves
such entries out and reports them.

A replacing rule whose matchers differ from the bundled rule's uses
its own matchers, not the bundled rule's native precision profile; one that
keeps the bundled matchers and changes only metadata or score keeps the
profile. Start a replacement from `telltale rules export-default` and keep its
`id`.

`labeled_organization_rules_document` and `labeled_override_document` take a
label you choose. It names the input in errors and is reported as the
document's `label` in the effective configuration, so treat it as visible to
operators: 1 to 64 characters
from `A-Z a-z 0-9 . _ -`, unique among inputs of its kind. Do not pass a path.
An unlabelled input is named by its 1-based position among inputs of its kind.

These failures are `PipelineError::Compilation` whose `source()` is a
`RuleContentError`: a closed `RuleContentErrorCode` (a `#[non_exhaustive]`
enum) and the name of the input, such as `organization:<label>`,
`override:<label>`, `explicit:<n>` for a `rules_document`, `package:<n>` for
the n-th `rule_package`, or `policy:1`. It never holds document text, rule
IDs, or paths. `Display` is the code's text.

| Code | Failure |
| --- | --- |
| `InvalidLabel` | a label outside the allowed form, or one name for two inputs |
| `InvalidDocument` | a rules, organization or override document, rule package or policy that does not parse, is larger than its limit (4 MiB for rules and packages, 1 MiB for overrides and policies), nests `[` and `{` more than 128 levels deep, or whose rule fails its own validation (such as Rule v1, an unknown field, an invalid pattern or an unsupported level) |
| `UnsupportedVersion` | an override document or policy whose `version` is not 1 |
| `DuplicateId` | a repeated or reused definition ID, or a replacement that changes the Rule v2 `id` |
| `InvalidOverride` | an override entry with an empty `rule_id` or `reason`, a `reason` over 256 characters or with control or invisible formatting characters other than tab and newline, or that sets nothing |
| `UnknownRuleId` | an override `rule_id` that no rule or chain modifier has (when `skip_unknown_override_rules` is `false`, the default) |
| `ExceedsBounds` | more than 1024 text inputs in all, more than 256 rule packages, more than 3725 rules and chain modifiers (with the 371 bundled process-chain rules, a 4096-entry catalog), or more than 256 override entries applied to one rule |

```rust,no_run
use telltale_core::{CompilationError, Pipeline, PipelineError, RuleContentErrorCode};

# let override_yaml = String::new();
match Pipeline::builder()
    .labeled_override_document("fleet", override_yaml)
    .build()
{
    Ok(pipeline) => { /* compare semantic_provenance, then swap */ }
    // Prints "rule_content_unknown_rule_id in Some(\"override:fleet\")".
    Err(PipelineError::Compilation(CompilationError::RuleContent(error)))
        if error.code() == RuleContentErrorCode::UnknownRuleId =>
    {
        eprintln!("{error} in {:?}", error.document())
    }
    Err(PipelineError::Compilation(cause)) => {
        eprintln!("{cause}; keeping the active pipeline")
    }
    Err(other) => eprintln!("{other}"),
}
```

Two rule packages with one ID or namespace fail with `DuplicateId`, without the name
of an input. The other `Compilation` causes are
[typed as well](#typed-pipeline-errors). No cause names a rule ID or quotes a document.

Telltale does not fetch, sign, or schedule rule content. Obtaining and
authenticating documents is the host's job.

### Evidence

`action.evidence()` holds one `ActionEvidence` per rule or modifier that
counted for the action: `field()`, `rule_id()`, and `redacted_value()`, which
crossed `redact_sensitive_text` and is at most 512 bytes and 80 tokens.

- A field whose redaction fits is shown whole. A longer field is shown as an
  excerpt of about 160 bytes before and 240 after the hit that counted:
  the first match of the rule's counting matcher for a Rule v1 rule; for a
  native predicate that counts one command stage, path, key reference or
  credential token, the first match inside that occurrence, never an earlier
  one the predicate rejected; or, for a download link, the stage that runs the
  artifact or the piped pipeline. `elided_before()` and
  `elided_after()` say whether field text was cut on each side. The last step
  of redaction can make an excerpt longer than 512 bytes with its markers; it
  is then cut again, so either can be true of a field that fits without them.
  Evidence without a single span (a whole-field predicate) starts at the field
  start.
- A hit past the sanitizer's 4 KiB input bound is still shown: the excerpt is
  cut from the redaction of a region around the hit. Both cuts of that region
  drop the fragment that holds them, as the input bound does, including a
  quoted value that spans the cut, so a secret that straddles a cut is never
  partly shown. A leading cut inside a private key block moves past the
  block's end. A leading cut also moves past the end of a value whose label is
  earlier on the cut's line: an authorization value, which runs to the line end
  or `;`, or a quoted value, including one whose quotes are escaped or encoded
  (`\u0022`). Only the 16 KiB of the line before the cut are read for such
  labels; a longer line whose earlier part holds a backslash or an
  authorization word is skipped to its end. The first 256 bytes after a
  leading cut, in whole fragments and at least three of them, are redacted but
  never shown: a label that would mask them (`--password`, `key =`, `Bearer`,
  the start of a path with spaces) may lie before the cut. Evidence can therefore be empty, with
  `elided_before` set.
- A value can have its name further away, as an item of a long list. An excerpt that
  can show a part of such a value is withheld: empty, with both `elided` flags set. So
  is every excerpt of a field over 256 KiB that holds a secret's name or a marker. The
  finding, its score and `omissions()` are the same either way.
- `tool_result` evidence of a [cut result](privacy-model.md#cut-results) that may not be
  shown is `[redacted]` alone, without `highlight()` and with both `elided` flags set.
- Where a command opens a quote before a secret's value and never closes it, the
  evidence masks the quote and the first word after it, and shows the rest of the
  command as redaction leaves it: readable, unless the evidence was cut, where the
  open quote hides the rest of its line. A hit that starts or ends inside what is masked
  has no `highlight()`.
- Evidence that record readers would refuse is corrected or withheld (see
  [record text](privacy-model.md#action-and-hooks-record-text)). A corrected
  excerpt has no `highlight()`; a withheld one is empty, with `elided_before()`
  and `elided_after()` both true.
- `file_path` evidence of a call with a command shows only words that the redacted
  command also shows, and the paths the call names itself. Rules match the other
  words too; each stands there as a marker.
- `highlight()` is the UTF-8 byte range of the hit in `redacted_value()`, set
  only when the position is exact: redacting the text before, at and after the
  hit separately gives the same text. It is `None` when redaction joins the hit
  to its neighbors (a secret's label outside the hit, for example), when a
  dropped fragment holds the hit, when the hit does not fit the bounds, or
  when the matcher does not match inside the occurrence a native predicate
  counted.
  Never infer a position from the text.
- Evidence is not reread from the source and rules are not rerun to place it.
  Event 3 evidence is unchanged.

### Same-pass context

`action.context()` is scan-time context from the same acquired observations; it
never reopens a source.

- Disclosure switches `user_text`, `assistant_text`, and `tool_arguments` default
  to false; enabling them is an explicit host decision. They do not change
  semantic provenance.
- `before` and `after` are each at most 32 neighbors.
- Only enabled user/assistant messages and non-result tool observations at
  proposed, requested, started, or completed stages contribute. The anchor, tool
  results, imported observations, and unknown bodies are excluded. The output of a
  command that Claude Code or Codex stores as a user message is a tool result here
  too, by the same rule as in [session records](#session-records).
- Each entry has `offset()`, typed `kind()` (`ActionContextKind`), observed
  `stage()`, optional `occurred_at()` and `tool_name()`, and `redacted_text()`.
  Text is [record text](privacy-model.md#action-and-hooks-record-text), and a
  withheld entry's `redacted_text()` is empty; each entry is at most 512 bytes
  and all context text at most 32 KiB.

### Bundled rule catalog

`bundled_rule_catalog(&options)` returns immutable presentation metadata
(`RuleCatalogEntry`: `id`, `kind`, `title`, `explanation`, `falsepositives`,
`category`, `severity`, `session_score`, `action_score`, `action_ordered`,
`action_within_seconds`, `action_link`, `atlas_tags`, `attack_techniques`,
`package_id`, and the descriptive metadata `uuid`, `status`, `description`,
`references`, `author`, `license`, `date`, `modified`, `related` and
`logsource`, with the `behavior_fingerprint` and `metadata_revision`
revisions) for core rules and the embedded community package; `package_id`
is `None` for core rules and `enabled` describes the default pipeline.
`Pipeline::rule_catalog(&options)` returns the same entries for any
pipeline's content, supplied documents, packages and policy included, with
`enabled` describing that pipeline. When
`options.process_chain` is set, it also lists every rule of the bundled
process-chain pack as `RuleCatalogKind::ProcessChain` (`"process_chain"` on the
wire), with its title, reason as `explanation`, category false-positive
guidance, score before environment false-positive controls, signal type
(`chain`, `atomic` or `correlation`) and, for correlations, its window in
`action_within_seconds` and `action_ordered` true, because their steps match in
sequence order. Process-chain entries carry MITRE ATT&CK technique IDs
in `attack_techniques`, as do Rule v2 documents through `attack.*` tags. Session scores are frozen compatibility
contributions; action scores are individual native contributions, not host
promotion totals. It exposes no detector internals, rule patterns, or
executable process AST. Like `ActionFinding`, catalog entries do
not implement `Serialize`. `rule_catalog_document(&options)` (and `Pipeline::rule_catalog_document`)
returns the same entries as a versioned `RuleCatalogV2` document
(`telltale.rule_catalog.v2`) with the pipeline's semantic identity; publish it
to services that render detections. `telltale rules catalog` prints it for the
CLI's resolved rules. Its JSON Schema is
[`schemas/rule-catalog-v2.schema.json`](../schemas/rule-catalog-v2.schema.json);
catalog v1 is kept as a historical schema.

### Effective configuration

`Pipeline::effective_configuration(&options)` returns what one built pipeline
runs as a versioned `EffectiveConfigurationV1` document
(`telltale.effective_configuration.v1`), for a page that shows an operator what
an endpoint runs. It lists the same entries as `Pipeline::rule_catalog_document`
for the same options, with the same semantic identity, and adds where each
came from instead of display metadata:

- `packages`: each rule package's ID, version, content SHA-256, and whether it
  is `embedded` or `supplied`;
- `documents`: each text input of the builder (`organization`, `explicit`,
  `override` or `policy`) by label, or by 1-based position among its kind when
  unlabelled, and content SHA-256;
- `definitions`: per rule, chain modifier and enabled process-chain rule, its
  effective `enabled` flag and, when it is off, `disabled_by`: `definition`
  (its own definition, and no override sets `enabled`), `override` (the last
  override that sets `enabled` sets `false`) or `policy` (enabled until the
  policy left it out); its session and action scores, the tier whose
  definition is in effect and `replaced_tier`, the tier of the definition it
  replaced by ID; the package or supplied document that defines it; and each
  override applied to it, in order, with its document label, its `reason`
  and the values it set.

Each override entry is listed even when it set a value the definition already
had; for `enabled` and for `score`, the last entry that sets that field decides
it. The document holds no rule matchers, paths or document text; the only
operator-written text is the override `reason`, at most 256 characters without
control or invisible formatting characters, and the labels you gave the
builder's inputs. A pipeline over rule files
rather than builder text reports no `documents` and no document labels. Every
list has a stable order, so equal configurations serialize to equal bytes.
`EffectiveConfigurationV1::to_json` and `from_json` produce and parse it
strictly: an unknown field, another version or input over 8 MiB
(`EFFECTIVE_CONFIGURATION_MAX_INPUT_BYTES`) is rejected with a closed code. Its
JSON Schema is
[`schemas/effective-configuration-v1.schema.json`](../schemas/effective-configuration-v1.schema.json).
`telltale rules list` reports enabled rules and their scores from the same view.
This document is not the `effective_configuration` object of the CLI's scan
summary, which records a scan run's settings, outputs and rule sources with
hashed paths; the two share only a name.

## Session records

`Pipeline::read_session_records(&source, &options)` (or the free function
`read_session_records`) returns one page of redacted records from one session
source, in store order. It is read-only: no scanner state, checkpoint, or event
is written.

A page of a JSONL source can take more memory than a scan of it, 12.4 GB for a 120 MiB file
of tiny tool calls ([source size](#source-size)), which a lower `max_source_bytes` or a
process of its own with a memory limit bounds.

A `SessionRecord` has `ordinal`, terminal `session_id`, `occurred_at` (source
time only, never the read time), `kind` (`user_message`, `assistant_message`,
`tool_call`, `tool_result`, `other`), terminal `tool_name`, redacted `text`,
`truncated`, `imported`, `injected`, `output_in_user_message`, and `record_key`.

`SessionRecordOptions`, `SessionRecordContent` and `SessionRecordText` are
`#[non_exhaustive]`: start from `SessionRecordOptions::default()` or
`SessionRecordOptions::full_transcript()`, and
`SessionRecordContent::default()`, `transcript_without_results()`, or `all()`,
then set fields.

| Option | Default | Accepted |
| --- | --- | --- |
| `content` | every class off | `transcript_without_results()` (user, assistant, tool calls) or `all()`; tool results are their own switch |
| `text` | `Bounded` | `Bounded` (cut to `max_record_bytes`) or `Full` (the whole text; see [full transcripts](#full-transcripts)) |
| `max_records` | 256 | 1..=4,096 |
| `max_record_bytes` | 4,096 | 64..=4,096; validated in both modes, applied only with `Bounded` |
| `max_total_bytes` | 256 KiB | `max_record_bytes`..=4 MiB; a page always holds its first record |
| `max_source_bytes` | 128 MiB | 1..=128 MiB; a JSONL or log source is read whole for every page, so memory follows what the source holds, as for a scan ([up to about 100 times its size](#source-size) in a file made of tiny calls) |
| `after_ordinal`, `after_record_key` | none | the key requires the ordinal |
| `since`, `until` | none | RFC 3339, `since` inclusive, `until` exclusive; records without a source time are left out when either is set |
| `session_id` | none | the raw id, or the one that records, events and actions report, which is a hash unless the raw id is at most 128 lowercase letters, digits, `_`, `-`, `.` and `:` and holds nothing like a credential; text in the form of such a hash (`[session:<64 hex digits>]`) is always taken as one; required for `opencode.sqlite` and `openclaw.sqlite` |
| `root` | none | the approved discovery root of the source |

Out-of-range options fail as `InvalidOptions` before any source I/O.

**Paging.** When `has_more()` is false, the page holds every matching record
after the cursor. When it is true, continue with `after_ordinal =
next_after_ordinal()` and `after_record_key = next_after_record_key()`.
Ordinals increase in store order, are not dense, and stay the same while the
store only grows at its end. For a JSONL or log source an ordinal is the
record's index among the source's readable records; for `opencode.sqlite` and
`openclaw.sqlite` it is built from the row's `seq`, so a row left unread
(counted in `quarantined_units()`) moves no other record's ordinal. With
`after_record_key`, the read fails as
`session_record_cursor_changed` unless the record at that ordinal still has
that key, which reports a store that was truncated, replaced, or rewritten at
the cursor. The key covers that one record, as redacted: an upgrade that
changes redaction can change its key, and so fail a read that resumes from it,
while its source row is unchanged. So can an upgrade that reads more of a record,
or reads records it left out before: in a JSONL or log source those move the
ordinals after them. A change before the cursor that
leaves an equal record at the cursor's ordinal, and a store row added with a
lower `seq`, are not detected, and continuing does not return what they added.
Without a key nothing is checked. Neither kind of cursor returns text an earlier
version dropped before it. To recover that text after an upgrade, read the
affected sessions again from the start without a cursor, and reconcile the
records you stored, and the action links that name them, by `ordinal` and
`record_key`. A caller that reads a store something else
may rewrite starts again from the beginning. One page of a store read per
session is read in windows, each in its own read transaction, so a page is not
one snapshot of a store that changes during the read.

A read stops when it has used `max_source_bytes`, or after 4,096 windows of a
windowed store. If it found no matching record by then, it returns an empty
page with `has_more()` true: `next_after_ordinal()` is the store position it
reached and `next_after_record_key()` is `None`, so the next read continues
there without a key. A filtered prefix of any length is reached this way, one
budget per page. Only a single store row larger than `max_source_bytes`, or a
JSONL or log source larger than it, fails as `source_limit_exceeded`.

**Sources.** `claude.projects`, `codex.sessions`, `codex.archived_sessions`,
`codex.headless_sessions`, `openclaw.agents`, `qwen.projects`, `pi.sessions`
and `copilot.session_events` are read whole under the bounds a scan applies
(8 MiB per record), with `max_source_bytes` as the source bound. A source over
it fails as `source_limit_exceeded`; it never returns a silent part. Each page
reads the source again. With the `opencode-sqlite` feature, `opencode.sqlite`
and `openclaw.sqlite` are read one session at a time, oldest first by the
store's per-session `seq`, in windows of 256 rows or 32 MiB. Without
`session_id` they fail as `transcript_session_required`; if the session's rows
lack a distinct non-negative integer `seq`, the read fails as
`transcript_order_unavailable`; an OpenCode store without the v2 tables fails
as `unsupported_source_schema`, or as `retired_source_format` when it is the
older `message`/`part` store. An
`openclaw.sqlite` row stored zstd-compressed is decoded and read like a text
row; a row larger than 8 MiB stored or decoded, or whose frame is invalid, is
not read and counts in `quarantined_units()`. Hook journals are not transcripts
(`unsupported_source_identity`).

**Opening.** With `root`, the source is opened under the root's trust anchors
as bounded discovery does, and a link fails as `non_regular_source`. For
`opencode.sqlite` and `openclaw.sqlite`, the store and its `-wal`, `-shm`, and
`-journal` files are checked that way. SQLite then opens the store by name
without following a link in any component: the root is resolved, so aliases
at or above it (such as macOS `/var`) are accepted, and the part below it is
kept as given, so a link that appears there after the check is refused. A file that is
not a link and replaces one of them between the check and the open is not
refused, and a FIFO put there can block the read. SQLite reads a store in WAL mode through its `-wal` and `-shm`
files and may create or refresh them in the store's directory, as a scan of
the store does. A source outside `root` is opened without following a link
anywhere in its path. Without `root`, the path is resolved once and then
opened without following links.

**Privacy boundary.** Text is redacted by the evidence sanitizer; line breaks
are kept and other whitespace runs in a line become one space. Message text
comes from text parts only: tool use, tool result, reasoning, image, and other
parts never enter a message record. Tool calls carry the call's arguments,
which for a write or patch tool include the file body or patch text; a caller
that must not receive file content leaves tool calls off. Tool results are a
separate opt-in class
that also holds command output a harness stores as a user record: for Claude
`<bash-stdout>`, `<bash-stderr>`, `<local-command-stdout>`,
`<local-command-stderr>` and `<task-notification>`, for Codex
`<user_shell_command>`. The rule recognizes what the harness writes: a line
that opens with one of those tags, or a tag with its closing tag later.
Such a record has `output_in_user_message()` true. Words the user typed in the same
message are in its text too and are not told apart from the output, so a caller that
sends tool results but must not send prompts holds back the whole record. Do not look for
the tag in the text instead: a cut can remove it. False does not prove that a result holds
no typed words: a harness can write the user's answer to a question or a refusal into the
result of the tool. A message with a tag behind words on its line and no closing tag is a
`user_message`, with the output in it.
Kinds follow the record shapes each harness writes. Text shaped to pass as a
prompt and a record shape no harness writes are read as the kind they claim, as a scan reads them, and redacted like any other text. `record_key` is a SHA-256
over kind, tool name, the text redacted at 4,096 bytes, `occurred_at`, and
`imported`: it reveals nothing redaction hides and does not change with
`max_record_bytes`.

**Tool call text.** For every source, the text of a `tool_call` record is the
call's reported arguments. Arguments that are an object, array or other
non-string value are canonical JSON: sorted keys, no insignificant whitespace,
and a line break inside a string as `\n`. Arguments that are one string are
that string, with its own line breaks. Codex reports a function call's
arguments as one string, so that text is usually JSON but as the model wrote
it, not canonical. A call that reports no arguments has empty text. The text is
redacted, and cut with `Bounded`, like any other, so a host that parses it must
also accept text that is not valid JSON. This form is part of the Supported
session-record contract. `record_key` covers the text, so a change of form
also changes the keys of those records.

**Tool result text.** The text of a `tool_result` record is the returned
text. A result that is a list of content blocks is the text of its text blocks
and embedded text resources in order, each on a new line, then one line of
canonical JSON for each block that holds anything else, without that text. Any
other value is canonical JSON.

**Text the harness wrote.** Harnesses put their own text in the user role:
environment context, project instructions, skill bodies, compaction summaries,
scheduled prompts, other agents' messages. Such a record keeps its
`user_message` kind, place, text and `record_key`, and `injected()` says how it
is known not to be the user's:

| Value | Meaning | Where |
| --- | --- | --- |
| `Marked` | The store has a field beside the message that says the harness wrote it, which typed text cannot set. | Codex content kinds, Claude `isMeta` and `isCompactSummary`, Qwen `provenance` and `subtype`, `openclaw.sqlite` `provenance`, Copilot autopilot continuations |
| `TextForm` | No such field; all of the message's text has a form the harness writes, such as `<environment_context>…</environment_context>`. A user can type the same text. | Codex messages without content kinds, Claude |

Where the harness's field says the user wrote a message, its text is not
considered, so a typed look-alike is not labelled. A value Telltale does not
know, and fields that contradict each other or the content shown, give no label.
`Marked` repeats what the store says and does not authenticate it: whoever can
write the store can set the field, so do not base a trust decision on it. Treat `TextForm` as a hint:
fold such a record or show it apart, but do not drop it. `None` means only that
the store gives no evidence. Any message in `opencode.sqlite`, `pi.sessions` and
`openclaw.agents` has no label. Neither has the prompt in a Claude subagent
transcript, which the parent agent usually wrote: do not present the user
messages of such a transcript as the human user's words. Detection does not read
the label: rules see injected text like any other user message.

**Imported history.** Records a store holds as history imported from another
session (for example a Codex turn imported into a rollout) are returned in
store order like any other, with `imported()` true. The flag is part of
`record_key`, so a record that changes between imported and native is a
changed cursor record, and an imported copy does not share the original's
key.

`SessionRecordReadError` carries a closed code only, never a path or session
content.

### Full transcripts

`SessionRecordOptions::full_transcript()` reads user and assistant messages
and tool calls, without tool results, each with its whole redacted text
(`text = SessionRecordText::Full`). It is a mode of the same reader: order,
ordinals, `record_key`, cursors, paging and failures are as described above,
so a cursor taken in either mode resumes the other. Set
`content.tool_results` to add results (including command output a harness
stores as a user record) and `content.user_messages = false` to leave prompts
out. A message whose text is only whitespace is not a record in either mode;
a tool call or result with a tool name is one even without text.

```rust
let mut options = SessionRecordOptions::full_transcript();
options.root = Some(discovery_root);
// For a later poll, restore `after_ordinal` and `after_record_key` saved for
// this source (and, for a SQLite store, this `session_id`).
loop {
    let page = pipeline.read_session_records(&source, &options)?;
    ship(page.records())?; // on refusal, return before moving the cursor
    if let Some(ordinal) = page.next_after_ordinal() {
        options.after_ordinal = Some(ordinal);
        options.after_record_key = page.next_after_record_key().map(str::to_owned);
        save_cursor(options.after_ordinal, options.after_record_key.as_deref())?;
    }
    if !page.has_more() {
        break; // poll again later from the saved cursor
    }
}
```

The library keeps no cursor and delivers nothing; the caller owns both.
Move the cursor only after the records it covers are handed off, and take the
cursor of every page, including the last one. A page read from a cursor that
was not moved past it returns its records again. That replay is how a refused
handoff is retried, and it is also what you get by polling from the previous
page's cursor after the final page.

- An empty page without more has `next_after_ordinal()` `None`: keep the
  cursor you have. An empty page with more has an ordinal and no key; take
  both, so the key is cleared.
- `session_record_cursor_changed` means the store no longer holds the cursor
  record. Read the session again from the beginning without a cursor, and
  drop or reconcile what you already shipped by `ordinal` and `record_key`.
- A cursor belongs to one source, and for `opencode.sqlite` and
  `openclaw.sqlite` to one `session_id`, because those stores number each
  session on its own. Keep one cursor for each.
- Check `truncated()` on every record and `quarantined_units()` on every page:
  a full transcript can still be cut or leave a record out under the bounds
  below. A record returned without an id or name that cannot be one is counted
  too.
- Tool results stay off unless `content.tool_results` is set. Hand-off
  receives redacted text only.

The CLI command `telltale investigate transcript` exports the same records in
bounded mode, one page per run: pass `--after-ordinal` and `--after-key` from
its output to continue. It is independent of scanning and of every sink.

Text goes through the same evidence redaction, with line breaks kept and
other whitespace runs in a line collapsed to one space, in pieces of one
sanitizer call each, and is never cut to an output size. A piece ends at a line
break, or inside a line longer than one piece at a run of spaces, only where
cutting can be shown to change nothing: never inside an assignment (an
authorization value runs to the end of its line, a quoted value or key to
its quote), after an open path separator, before an escape, or after a word
a pattern continues across whitespace. These rules are conservative, and a
bounded number of boundaries is tried per piece. Where no boundary can be
shown safe within the piece, as in an unbroken run longer than 4 KiB, the
rest of the record is withheld, the text ends in `[truncated]`, and
`truncated()` is true. As a second check, every two adjacent pieces are
redacted again together; where that differs from the pieces, the text is
withheld from the first of them on. Text past 256 KiB is withheld the same
way.

Redacted text can be longer than its source, as a marker can be longer than
the value it replaces (`TOKEN=x` becomes `TOKEN=[redacted-secret]`). The last
redaction step, which masks what the earlier rules leave of a value (rule 6
of the [privacy model](privacy-model.md#2-redacted-excerpt)), reads the
redacted text again the same way: in pieces, and only up to 256 KiB. Where
that text holds such a value and this reading withholds the rest of it, past
256 KiB or where a piece of it has no safe boundary, the record is cut there,
ends in `[truncated]`, and `truncated()` is true, also when the source text
was within 256 KiB and was not cut. A cut at a piece with no safe boundary
withholds the record text from that piece on. If nothing before it can be
kept, only `[truncated]` remains. Other redacted text is returned whole, also
over 256 KiB, and so is text that the step leaves as the earlier rules left
it, as the privacy model describes.

The markers over values that only a neighbouring field names come after all of
this and cut nothing. Redacting a returned text once more can cut it, as those
markers move where its pieces end.

Fitting pieces at cuts, redacting text again until it settles, and the last
covering step, which no budget charges, each read text more than once, so
crafted text can cost several times what ordinary text of its size costs.
There is no latency bound; read sources off any latency-sensitive path.

`max_record_bytes` does not apply. A record larger than `max_total_bytes` is
returned alone on its page, so a page can exceed the page budget by one
record; memory follows the largest record, as it follows the source for a
JSONL read.

The text of a [cut tool result](privacy-model.md#cut-results) that may not be shown is
`[redacted]` alone, and `truncated()` is true. A result without text has empty text.

`truncated()` is also true when the source read itself left part of a value
out: a tool argument or result over a bound of that client's source read is
replaced before redaction. A tool argument string over 4 KiB is kept whole,
up to 64 KiB for the call, where the client's tool table declares it as
authored text: shell commands, patches, written and replaced file text,
notebook and script source, and prompts and messages to other agents. So are the
words of a completed Codex command. A tool the client's table does not list, such
as a plugin's or an MCP server's, has every string argument kept that way, since
its argument names say nothing certain about what they hold. That another client
has a tool of that name changes nothing. Any
other argument string over 4 KiB is replaced, also text nested inside an
argument (OpenClaw's `edits` array). A tool result over 64 KiB of text is
replaced; rules read [lines from both ends of it](rule-format.md#long-results).
Where a call's values fit on their own but not together, other
arguments and the result are given up first, then authored text, then the
command, and paths and URLs last. A replaced value marks the record. A message
over 256 KiB is not
returned at all; it is counted in `quarantined_units()`. The bound is on the
message as JSON text, where a line break or a quote takes two bytes. Rules read
messages under the same bound; the session's other records are still evaluated
and returned.

Each read of a JSONL or log source parses it whole, as above; a cursor only
decides which records are returned and redacted. Polling an unchanged or
growing JSONL source therefore costs one parse of the source per page, and a
source over `max_source_bytes` (128 MiB at most) fails as
`source_limit_exceeded`. An `opencode.sqlite` read starts at the cursor's row.

**Accepted limits.**

- The SQLite files are checked before SQLite opens them by name; a link
  swapped in between those steps is only refused at the final component.
- Long text is redacted in chunks: at line breaks with `Bounded`, and also at
  spaces inside a long line with `Full`. Where a cut could split a value, the
  text from the cut on is withheld and the record is `truncated`. The final
  `Bounded` size limit is separate: if it cuts inside a prefixed literal or
  a call such as `b"…"` or `SecretStr("…")`, the start of the secret can
  remain visible. See the [privacy model](privacy-model.md).
- `has_more()` can be true for a windowed store when the rest of the session
  holds no matching record.
- An `opencode.sqlite` or `openclaw.sqlite` session named by its hashed
  terminal form is found by scanning at most 100,000 stored session ids of up
  to 4 KiB each (8 MiB in all); past those bounds the read fails as
  `source_limit_exceeded`, and the session's actions have no link.

### From an action to its record

`ActionFinding::session_record_link()` names the `tool_call` record of an
action on a tool request. The scan computes `ordinal()` and `record_key()` with this
reader's own code, so they are the values `read_session_records` returns for
that call while the store is unchanged. In a SQLite store, a session with a
hashed id is found by a bounded scan (see the accepted limits above); a session
that scan does not reach has no link:

```rust
for action in &scan.action_findings {
    let Some(link) = action.session_record_link() else { continue };
    // `records`: read from `scan.source`, with `session_id` set to
    // `action.session_id()`.
    let record = records.iter().find(|record| {
        record.ordinal() == link.ordinal()
            && record.kind() == SessionRecordKind::ToolCall
            && link.record_key().is_none_or(|key| key == record.record_key())
    });
    // Without a key, a store rewritten since the scan goes unnoticed.
    let confirmed = record.is_some() && link.record_key().is_some();
}
```

Compare the ordinal and, where the link has one, the key, among records of the
same source and session. Calls that look alike can share a key, an ordinal can
name another record once a store is rewritten, and `opencode.sqlite` and
`openclaw.sqlite` number each session on their own. The link does not depend on
`content`, `since` or `until`: a read that leaves the record out has no match,
and the link is still set. Leave `max_source_bytes` at its default, because a
lower one also loads less of the tool results that Claude stores in files of
their own. A record with very many of them can then be quarantined in one read
and not in the other, which shifts every ordinal after it.

`record_key()` is `None` for a call that the scan's limit on argument text does
not hold (see below). The ordinal does not depend on that limit, and it is just
as exact: in the store as the scan read it, the record at that position is the
call. What is missing is the check. If the store was rewritten between the scan
and the read, the position can hold another record, even another tool call, and
nothing shows it. A record there that is not a `tool_call` shows that positions
have moved; one that is proves nothing. So show the call as the one at that
position, not as confirmed. If you keep links, read the record right after the
scan and store its `record_key()` with the ordinal.

`opencode.sqlite` stores a call's execution and result in the request's own
entry of one message, so an action on one of those stages links to that
request. Every other source stores a result on its own, and an action on it has
no link: a call id can be reused, or belong to a call of another tool, so it
does not prove which request the result answers. Nothing is inferred from call
ids, times or neighboring records.

The link is `None` for:

- an action on anything but a tool request or such a stage: a result stored on
  its own, a message, or a command the user ran;
- a hook journal, and so every hooks evaluation: journals are not transcripts;
- a session of either SQLite store whose rows do not each hold a distinct
  non-negative integer `seq`, whose stored id is not in Unicode NFC, or whose
  table declares a collation;
- a row of either store with a `seq` of 2^44 or more, and an `opencode.sqlite`
  message with an entry past the positions an ordinal can number: a read that
  reaches such a row fails as `transcript_order_unavailable`;
- an `opencode.sqlite` store without its unique index on `(session_id, seq)`,
  or with one that SQLite reports as damaged;
- an `opencode.sqlite` session whose id is reported as a hash and has no row in
  `session_v2`, where the reader looks for it, or whose store declares a
  collation for that table;
- a session of either SQLite store whose id is reported as a hash and that the
  reader's bounded scan does not reach: in the order SQLite lists the stored
  ids, it comes after an id over 4 KiB, after the first 100,000 ids, or past
  their first 8 MiB;
- a call without a name and without arguments, for which the reader has no
  record;
- an `opencode.sqlite` session past the 500,000 rows that one scan checks for
  `seq`, over all the windows it tries, rows of sessions the reader does not
  reach included.

Every other call gets its ordinal, however many have an action. Only keys have a
limit, because they take redacted text: one scan of a source computes them for
calls with up to 64 KiB of arguments in total, counted before redaction, which
is about 300 short commands or a handful of file writes. A call that does not fit what is left has a link
without a key, and a shorter one after it can still have one. Only calls with an
action count, each once and in the order of `action_findings`, including calls in
a session the reader does not reach, which have no link. One stored
without arguments takes nothing from the limit, so it always has a key.

A quarantined unit is not evaluated, so it has no action to link. Linking never
changes a scan's outcome, its other output or its resume token, and action
records v1 and v2 do not carry the link.

The link refers to the store as the scan read it. It is not an identity of the
call: a row updated in place can get another key, and a later read then finds
no match. To recognize a repeated action, use `coordinate()` or
`replay_identity()`.

## Host wire and durable handoff

`ActionFinding` is a Rust value and deliberately does not implement
`Serialize`. Telltale's cross-process formats are explicit, versioned schemas:
Event 3 for session events, action records v1 and v2 for actions, and rule catalog v2
for presentation metadata. Hosts forward these; they do not design their own
action format.

`SourceScan::action_records_v2()` returns one `ActionRecordV2`
(`telltale.action.v2`) per action finding in `action_findings` order. Both
versions emit no records for a failed source or a compatibility scan.
`SourceScan::action_records()` still returns `ActionRecordV1`
(`telltale.action.v1`), whose frozen client vocabulary
(`ACTION_RECORD_V1_CLIENTS`) excludes later clients such as Pi.

Apart from the version marker, v2 differs from v1 in two places:

- `client` is a pattern-constrained string in the JSON Schema and must name
  a `ClientId` known to the consuming build. A consumer built before a new
  client rejects its records with `unknown_client`. Move producer and
  consumer pins together.
- `destinations` carries optional `DestinationFacts` from
  `ActionFinding::destination_facts()`. It is null unless the action carries
  `exfil.outbound_upload`. The receiver rejects facts that fail
  `DestinationFacts::is_valid()` or appear without that rule.

v2 has no field that pairs a scan record with a hooks record of the same tool
call. Pair by session until a later record version defines a call key.

A record carries the shared action fields (`coordinate` is the anchor
observation ID) plus the scan's `client`, `source_id`,
`source_path_hash` (as in Event 3) and `semantic_identity`, and
`session_event_id`: the `event_id` of the session Event 3 object at
`session_event_index()` in the same scan, or null. Event IDs
are fresh per scan, so that link holds only for records and events delivered
together. Every key is always serialized; absent values are null. See the
JSON Schemas for [v1](../schemas/action-record-v1.schema.json) and
[v2](../schemas/action-record-v2.schema.json).

```text
host envelope { host delivery key, tenancy, transport version,
                record: ActionRecordV2 }      -- one per action
Event 3 object                                -- session events, unchanged
```

- The receiver validates with `ActionRecordV2::from_json` or
  `ActionRecordV1::from_json` for the corresponding version (in
  `telltale-schema`, no SQLite), as it validates Event 3 with `Event3Record`.
  It rejects oversized input, another record version, unknown fields, values
  outside the schema, inconsistent values, and text that redaction's passes
  would still change, with closed error codes that contain no input text.
  Among the inconsistent values (`inconsistent_findings`) is a finding with
  `risk_points` above zero that has no contribution, as `promotion_score` would
  then be too low. The
  producer corrects or withholds such text before it writes a record (see
  [record text](privacy-model.md#action-and-hooks-record-text) for both checks).
  A consumer whose redactor differs from its producer's may reject valid output:
  a newer consumer when redaction grew stricter, an older consumer when it
  kept more text, so move producer and consumer pins together. Do not turn an unknown
  field or version into a rejected but acknowledged delivery.
- Delivery key: `record.delivery_key()`. It hashes the semantic identity with
  `replay_identity` when present, otherwise with `source_path_hash`,
  `coordinate` and the canonical finding IDs: equal coordinates distinguish
  neither stores nor the several process-chain actions one tool call can
  carry. Process-chain actions never have a `replay_identity`. A rules change
  gives new keys. Never derive a key from Event 3 IDs.
- Delivery aliases: `record.delivery_aliases()` starts with `delivery_key()`
  and, when `replay_identity` is present, adds the source-bound key the action
  has without one. Replay identity can come and go between scans of one store:
  a later identical candidate makes an earlier action ambiguous and withdraws
  its replay identity, and a rewrite that removes the candidate restores it.
  The source-bound alias survives both transitions; the replay alias matches a
  copy of the action in another source.
- Handled before: `record.check_delivered(lookup)`. A known alias alone is not enough:
  a scan can give a call first without the chain it completes, and a later one with it,
  under the same key. The check asks `lookup` for the value stored under each alias and
  compares the rules and the severity with all of them together:

  | `news()` | Meaning | What to do |
  | --- | --- | --- |
  | `New` | No alias is known. | Add the action. |
  | `More` | Known, but with rules it did not have, or a higher severity. | Update the stored finding, do not add a second one, and alert as for a new one. |
  | `ContentUnknown` | Its keys are known, but were stored without a value, or with one this version cannot read. | Compare with the record you stored, or take it as an update. It is said once. |
  | `Known` | Said before, also when it now says less. | Nothing. |

  Then write `entries()`: each is a key and a short text with the rule IDs and the
  highest severity so far. There are none when nothing changed. Keep the text as it is:
  one that is not exactly valid gives `ContentUnknown`. It lists at most 4,096
  rules, as many as a build can have, which takes about 400 KB; for an ordinary action it
  is some hundred bytes. If an action had more over all its records, only a higher severity
  would still be `More`.
  Decide on suppression
  after the check, and store the entries of a suppressed action too: a chain found on it
  later is `More`. Look up, store the action and write the entries in one transaction,
  before you check the next record. Where two processes share the store, take its write
  lock before the first lookup (`BEGIN IMMEDIATE` in SQLite). Without it both can add the
  action, or one can overwrite what the other stored, and the action comes again.
  The delivery key and aliases are byte-identical in v1 and v2 for the same
  action and semantic identity. Switching record versions preserves deduplication.
- Event link: `record.check_session_event(&event)` checks that a detection or
  process-chain `Event3Record` travelling with the record has the same client,
  source path hash and session and, when `session_event_id` is set, that it
  is that event, of the matching family, carrying every record rule. An
  unlinked record names no event; which event it travels with is the host's
  choice.
- A record or catalog version is frozen from the first release tag that
  carries it. After that, adding, removing or redefining a field is a new
  version and a new type; plan to accept both during a host upgrade. See the
  [0.8.0 migration guide](migrations/0.8.0.md#action-record-v2).
- Action record v1 is transitional. A later release plans Event 4.0 alert
  records that carry the same findings and evidence and keep the v1 delivery
  identity, with surrounding agent activity as separate records. v1 stays
  frozen while it ships and remains available for at least one minor release
  after those records ship. Rule catalog v1 is not affected.
- Keep terminal Event 3 separate from host extensions: `Event3Record` consumes
  one complete terminal Event 3 object (`Event` is the producer type, not a
  deserializer), and an augmented storage document is not a strict
  `Event3Record` input. Historical Event 3 rendering stays valid.

Do not reimplement replay hashing, delivery keys, event-link checks, redaction
re-checks, occurrence matching, context rereads, YAML catalog parsing, or
parser registration in a host; the facade supersedes them.

Preserve `stage` and optional `occurred_at` through storage. If a host needs
an observation-time fallback for indexing, label that basis instead of presenting
it as action time. Session-wide guidance and confidence are not action-specific.

Durable delivery needs more than a successful scan or queue send: acknowledge
durable retention, distinguish rejection from acceptance, and retain recoverable
downstream work before retiring the sender's pending copy. Identity alone cannot
rebuild a payload after source deletion, mutation, or movement outside a selected
window. Bound pending counts and bytes, make retries idempotent, and test restart
and capacity recovery with the actual host storage and transport. The CLI's
outbox guarantees do not transfer to an embedding host.

## Typed pipeline errors

`build` and the scan methods return `PipelineError`, a `#[non_exhaustive]` enum:

| Operation | Returned categories |
| --- | --- |
| `build` | `InvalidConfiguration`, `EmptyRuleSet`, `InvalidRiskThresholds`, `Compilation` |
| `scan_root_detailed` | `Discovery`, `Clock`, `Observation`, `InvalidOptions`, and `Compilation` only if the bundled process pack fails to load when `process_chain` is set |
| `scan_sources_detailed`, `semantic_provenance` | `Clock`, `Observation`, `InvalidOptions`, and the same `Compilation` case |
| `scan_sessions` | `Clock`, `Observation` |
| `scan_source_detailed_resuming`, `scan_source_resuming_controlled` | `Clock`, `Observation`, `InvalidOptions`, `InvalidResumeToken`, and the detailed `Compilation` case |
| `scan_sources_controlled`, `scan_root_controlled` | as `scan_sources_detailed` and `scan_root_detailed`; a [scan control](#bounded-work) stop is a result, not an error |
| `read_session_records` | `InvalidOptions`, `SessionRecords` |

`Observation` is batch observation-time validation, not per-source canonical
validation. Clock validation runs even for an empty batch. Source-processing
failures are per-source `scanner_error` events
(see [source outcome](#source-outcome)), not returned errors.

Display and Debug render closed codes (`pipeline_discovery_failed`,
`pipeline_clock_failed`, `pipeline_observation_failed`,
`pipeline_compilation_failed`, `pipeline_no_rule_documents`,
`pipeline_empty_rule_set`, `pipeline_invalid_options`,
`pipeline_invalid_resume_token`, `pipeline_session_records_failed`,
`pipeline_invalid_risk_thresholds`) without paths, configuration, or source
text, and so does every cause, which is a typed, closed value. A `DiscoveryError` keeps
the root in its field, for your operator. `PipelineError` is `Send + Sync`:

- `Clock(ClockError)`: displays `clock_format_failed`.
- `Compilation(CompilationError)`: `RuleContent(RuleContentError)` for
  supplied content, packages, overrides and policy (`code()` and the input
  label in `document()`), `RuleCompile(RuleCompileError)` for canonical
  compilation (including `bundled_rules_invalid` when the bundled rules that
  decide native action profiles do not load),
  `BundledContent(BundledContentError)` for content shipped with the build
  (`bundled_default_rules_invalid`, `bundled_community_package_invalid`,
  `bundled_process_chain_invalid`, `catalog_exceeds_bounds`), and
  `EffectiveConfiguration(EffectiveConfigurationError)`.
- `SessionRecords(SessionRecordReadError)`, `Discovery(DiscoveryError)` and
  `Observation(ObservationError)`.

`Error::source()` returns the cause, except for `InvalidConfiguration`,
`EmptyRuleSet`, `InvalidOptions`, `InvalidResumeToken` and
`InvalidRiskThresholds`; for `Compilation` it returns the inner error
(for example the `RuleContentError`), as before. Match the variants; do not
parse strings to classify failures.

```rust,no_run
use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError};

let pipeline = Pipeline::builder().build()?;
let options = DetailedEvaluationOptions::default();
match pipeline.scan_root_detailed(std::path::Path::new("/synthetic/session-root"), &options) {
    Ok(scans) => { /* host owns result handling */ }
    Err(PipelineError::Discovery(cause)) => eprintln!("{cause}"),
    Err(error) => return Err(error),
}
# Ok::<(), PipelineError>(())
```

Host entrypoints can keep `Box<dyn Error>` and use `?`.

## OpenCode acquisition

Enable `opencode-sqlite` to scan `opencode.sqlite` or `openclaw.sqlite`:

```toml
telltale-core = { git = "https://github.com/Dark-Roast-Cyber/telltale", rev = "<commit>", features = ["opencode-sqlite"] }
```

- It forwards `telltale-sources/opencode-sqlite` and accepts `rusqlite` from
  0.32.1 through 0.41. The host's lock chooses the release:
  - A host with no other SQLite binding should lock `rusqlite` 0.41.1, which
    bundles the SQLite fixed for RUSTSEC-2026-0459 and needs Rust 1.89
    (`cargo update -p rusqlite --precise 0.41.1`).
  - A host that also links SQLx 0.8.6 resolves `rusqlite` 0.32.1; both bind to
    `libsqlite3-sys` 0.30.1 and build on Rust 1.88. That SQLite is affected by
    RUSTSEC-2026-0459, which concerns opening a database and write-ahead log
    that a less trusted party wrote. OpenCode's store is written by the coding
    agent, so weigh that before enabling the feature in such a build. No SQLx
    release accepts the fixed `libsqlite3-sys` yet.
  - `make embedding-contract-check` builds the 0.32.1 end; the CLI and its
    tests build the 0.41.1 end.
- It also enables the `zstd` feature of `telltale-sources`, which links the
  pure-Rust `ruzstd` decoder (0.9.1 or later, MIT) to read `openclaw.sqlite`
  rows stored zstd-compressed. `telltale-sources` can enable `zstd` alone for
  `telltale_sources::compression::decode_zstd`, which decodes one frame up to
  a caller-given output limit and refuses a frame whose declared window or
  content size exceeds it before decoding.
- Without the feature, both SQLite readers fail closed per source with no source I/O:
  `failure()` reports `AcquisitionError::CapabilityNotCompiled`
  (`capability_not_compiled`), while Event 3 keeps the generic
  `canonical_acquisition_failed` code. Mixed scans keep JSONL successes.
- Without a resume token, an embedded scan evaluates OpenCode's bounded recent
  selection (see [limits](opencode-live-ingestion.md#failure-recovery-and-coverage)).
  Evaluating it can cost more than one scan may spend. The two methods that take a
  resume token then evaluate the oldest part that fits, and their token continues
  with the rest. The others evaluate the selection as far as they can, list the rest in
  `quarantined()` as `evaluation_capacity_exceeded`, and return a token past it.
  Every successful OpenCode scan reports `coverage() == Some(Partial)`; a
  failed scan reports `None`. Repeated unchanged
  input has stable action semantics with fresh Event 3 IDs and materialization
  clocks. `PartialSource` accounting never installs a whole-source baseline.
- CLI scan/watch aggregates also describe bounded selected windows, not
  cumulative snapshots or exactly-once actions: bootstrap-to-incremental
  selection can re-emit changed evidence on an unchanged store, though not for
  evidence that only [dropped out](telemetry-output.md). Do not count
  fresh aggregate event IDs as new actions.
- OpenCode investigation is deferred with either feature setting, before
  discovery, source I/O, or process spawn; a read-only provider is
  [Issue #42](https://github.com/Dark-Roast-Cyber/telltale/issues/42).

### Resuming OpenCode scans

`Pipeline::scan_source_detailed_resuming(source, resume, options)` is a detailed
scan of one source. A successful `opencode.sqlite` scan returns
`resume_token()`: an opaque, versioned `ResumeToken` bound to that source (by
client, source identity, and a hash of the exact platform-native path; no path or
content). Its evaluated checkpoint is monotone. An idle complete-window resume
keeps its token; unfinished overlap can advance its separate continuation without
moving that checkpoint. Sources without history to resume from, and every JSONL
source, return `None`.

- Start with a scan by this method (or `scan_source_resuming_controlled`) and
  `ResumeToken::from_earliest(&source)`, or `None` for the newest messages only; see
  [reading a store for the first time](#reading-a-store-for-the-first-time). A token from `scan_sources_detailed`, `scan_root_detailed` or their
  controlled forms can be past messages that were not evaluated.
- A host that keeps no token calls `scan_sources_detailed`. A first scan by this method
  can end before the newest messages, and only its token reads them.
- Persist `ResumeToken::as_str()` only after durably accepting that scan's
  findings, and only the token that
  [`resume_token_to_store`](#positions-and-the-clock) gives; restore it with
  `ResumeToken::parse`, which rejects unknown versions and malformed text with
  `ResumeTokenError`.
- A token names its coordinate: OpenCode stores issue
  `resume:v1:opencode.sqlite:session_part:` tokens. After a
  window that was cut (`resume_token()` from a scan whose v2 window did not
  hold the whole selection), they issue
  `resume:v1:opencode.sqlite:session_part_window:<checkpoint>:<cut>:<binding>`.
  Those continue strictly after the raw cut without the overlap, even when the
  cut is below the prior monotone checkpoint. Regression checks still use the
  checkpoint, not the cut. Complete windows
  return to the overlapping form. A token is opaque, so do
  not look into its text: `SourceScan::backlog_unfinished()` is `true` after a window
  that was cut, and `false` after a failed scan. Older
  `session_message_drain:` tokens still parse, but replay the checkpoint's
  overlap because they do not retain a trustworthy raw cut. Older readers
  reject the new coordinate. A `part` token from a release that read older
  `message`/`part` stores still parses but is not applied: the scan reads the
  bootstrap selection and returns a `session_part` token. A store without
  the complete v2 schema fails as `UnsupportedSourceSchema`
  (`unsupported_source_schema`) without a token; keep the prior token and scan
  again once the store's schema is complete. An older `message`/`part` store
  fails as `AcquisitionError::RetiredFormat { format: "opencode_message_part" }`
  (`retired_source_format`), also without a token. Its
  `SourceScan::failure()` is set as for any failed source, and its
  `acquisition_error()` tells it apart from other failures and from an empty
  scan. A host that reports it as a coverage limitation rather than an error
  matches the variant; nothing in the store was read beyond its schema
  catalog.
- Earlier releases issued `session_message:` and `session_message_window:`
  tokens of the same form, and did not read message parts. Such a token still
  resumes. If the store has a `session_part` table, the scan starts at the
  store's earliest message, reads only messages with parts below the
  checkpoint's overlap, and keeps the checkpoint. These are the messages earlier
  releases read as empty. Scan again
  with each returned token until `backlog_unfinished()` is `false`. See
  [message parts](opencode-live-ingestion.md#message-parts).
- Token checkpoints remain nonnegative. A v2 raw cut instead preserves the
  native signed 64-bit integer `time_updated`, including negative values, and
  must not exceed its checkpoint. For example, checkpoint `0` can have an
  unfinished overlap ending at `-2`; continuing after that cut still acquires a
  row at `-1`, while a cut at `-1` continues from `0`. This is progress, not
  authorization: supplied cuts never remove row/byte admission caps, whole
  timestamp-group boundaries or checkpoint regression checks.
- A store in which every `time_updated` is negative has no checkpoint. A scan that reads
  all of such a store has no failure. From the [earliest
  token](#reading-a-store-for-the-first-time) it gives that token back, and otherwise none:
  scan again as you did. After a
  window that is cut at a negative time, `backlog_unfinished()` is `true` and the token
  continues in the same process, but `ResumeToken::parse` rejects its text.
  `resume_token_to_store` then gives the earliest token, so a host that ends there begins again.
  OpenCode does not write such times.
- Complete tokens and older drain-token replays read from
  the checkpoint minus a fixed ten-minute overlap, the same policy as the CLI
  cursor. Cut tokens instead use strict raw-cut continuation as described
  above. Expect actions from overlapping reads again; `check_delivered` recognizes them.
- A scan with a token also looks back at what the selected sessions did before, in a
  backlog as well. Where
  a selected call completes a chain that began up to ten calls earlier, the scan has
  the chain, and the actions of those earlier calls again, with the identities they
  had. A host that uses `check_delivered` delivers only what is new, also a chain on a call
  it knows.
  Process-chain findings come from the selected calls alone, and their
  `timeline_index` counts only those. So a repeat that one window would leave out can be
  reported after a cut, and a process chain with calls on both sides of a cut can be
  missed.
  The rest of the scan, such as counts, quarantined units and the next token, says
  nothing of the earlier calls. A scan without a token does not look back, nor does the
  first one with a token from before parts were read (`session_message:`). The
  [limits](opencode-live-ingestion.md#chains-that-began-before-the-overlap) are those
  of the CLI.
- Resumed reads evaluate bounded windows and issue cut tokens until the
  selection completes, which `backlog_unfinished()` tells.
- These resumed acquisition failures are atomic, with `coverage() == None` and
  no new token. A tokenless bootstrap is a bounded rebaseline with possible
  history gaps, not an overlap-safe rollback:

  | `failure().acquisition_error()` | Cause | Host action |
  | --- | --- | --- |
  | `BoundedSourceRead(LimitExceeded)` | In a store without a `session_part` table, one whole `time_updated` group cannot fit a bounded window (ordinary larger selections return cut windows instead; with the table, the messages that do not fit are quarantined and passed), or a read over the store's admission bounds: a selected cell or column name over 8 MiB (a message `data` cell over it is quarantined instead), or more than 128 MiB or 100,000 selected rows. | Do not advance the token. A tokenless bootstrap may abandon unevaluated history; it does not guarantee that an oversized group or row becomes readable. This recovery is for resumed reads only: a source read without a token, such as a JSONL or log source over its read limits, fails the same way again until it shrinks. |
  | `ResumeRegressed` (`resume_regressed`) | No message or part with an integer `time_updated` at or after the token's checkpoint remains: a restored or replaced database, or newest rows deleted (ordinary session deletion or undo can do this) | Recover the source snapshot, read the store [from its earliest message](#reading-a-store-for-the-first-time), or explicitly accept bounded tokenless rebaselining and its history gap; `check_delivered` recognizes repeats. |

  Not detected: a replaced store whose newest row is at or after the checkpoint,
  and a clock rollback while rows at or after that checkpoint remain. Rows
  written below the overlap window in those cases are not read.
- Malformed or unsupported token text fails parsing as `ResumeTokenError`;
  `PipelineError::InvalidResumeToken` rejects a parsed token that does not bind
  to this source, including an older binding. For normal recovery, restore the
  correct source/token pair or explicitly accept bounded tokenless rebaselining
  and its history gap. Rejection by an older reader during downgrade is not
  permission to discard or rewrite an unfinished token; use the rollback rules
  below.
- A token can come to lie ahead of the clock; see
  [positions and the clock](#positions-and-the-clock).
- A token for another source or a non-resumable source returns
  `PipelineError::InvalidResumeToken` before any source I/O.

**Downgrade:** do not strip `continue_after_time_updated` while leaving
`draining: true`, or rewrite a `session_message_window:` or
`session_part_window:` token into an older
`session_message_drain:` token containing only the checkpoint. Older readers
then continue strictly after that checkpoint and can skip unfinished overlap.
Finish the drain with the new reader before downgrading, or restore a coordinated
earlier source/state/token snapshot (and matching accepted output). Dropping the
token and bootstrapping is not an overlap-safe rollback. See the
[migration guide](migrations/0.7.0.md#opencode-v2-changes-after-rc2).

#### Reading a store for the first time

A scan without a token begins with the newest 5,000 messages. Later scans go on from there
and never read the older ones. `ResumeToken::from_earliest(&source)` gives a token from
before the first message. Scan from it, and go on with the returned tokens until a scan was
not interrupted and its `backlog_unfinished()` is `false`: together these scans read all
that the store holds. Look at `interruption()` too: a first scan that was interrupted has
read nothing for good, and its `backlog_unfinished()` is `false` as well.

- The first pass reads the whole store, one window for each scan, the oldest messages
  first. A synthetic store of 60,000 messages (365 MB) took one minute in 21 windows with
  the bundled rules, and 4.5 minutes in 988 windows with a rule that matches every message,
  each at a peak of at most 170 MB. These are single runs of a release build. The newest messages come last. A host that wants these at once keeps two positions: one from a scan without a token for what
  is new, and one from the earliest message for the rest. `check_delivered` recognizes
  what both find.
- Go on with the `ResumeToken` value that the scan returned. In memory it also holds the
  size of the window that fitted, so the next scan does not search for one again. Its text
  does not hold that, nor does what `resume_token_to_store` gives. Where many
  messages match, a pass from the text each time took ten times as long in one run. The
  size moves the places where windows end. So a pass with it and one without can differ in
  long text that is left out because a window costs more than one scan may spend, which
  `bounded_units()` lists, and in process chains near a cut.
- Expect findings from old sessions. Their event times are those of the messages.
- Store the token after each window, as always. A host that ends goes on from there. A
  scan that was interrupted gives back the token it began with. Give it more time.
- A store without messages gives the same token again, without a failure. So does one in
  which every `time_updated` is negative, if one window reads all of it.
- `ResumeRegressed` cannot come from this token, only from those after it. After one, this
  token reads again all that the store now holds, without the gap that a scan without a
  token can leave.
- A window that fails as `LimitExceeded` (see the table above) stops the pass at that
  place. What is newer is then found only by a scan without a token.
- It is `None` for a source without tokens, such as a session file, which is read whole
  each time. A release without `from_earliest` rejects its text.

#### Positions and the clock

A message can be written after a scan and be dated before the last one it read. A scan
from a token finds it only if it goes back that far. After a cut (`backlog_unfinished()`)
a scan goes on strictly after it, and a message dated in the future moves a token ahead of
the clock. So store what `SourceScan::resume_token_to_store(began)` gives, not
`resume_token()` itself:

- The next scan from it reads again what is dated up to ten minutes before `began`, after a
  cut too. Expect these actions again; `check_delivered` recognizes them.
- Take `began` from the clock once, before the first scan of a source in a cycle, and use
  it for all scans that go on from each other in memory. The machine can sleep between
  two windows: with a later time, what was written before the second one can be missed.
- Go on in memory with `resume_token()`. The stored token would read the last ten minutes
  again each time.
- A host that is stopped after one window each time loses nothing, also where the last ten
  minutes hold more than one window: each cycle begins ten minutes before its clock or
  earlier, so it goes on as the clock does. Until one cycle gets to the end it is behind by
  up to ten minutes, and more if no window is finished at all.
- A message that is written more than ten minutes after its own date can be missed, as with
  the CLI.

`resume_position_ahead_of(now)` tells that a store holds a message dated more than ten
minutes ahead, by the rule of the CLI warning `source_position_ahead_of_clock`. A stored
token does not go there, so nothing is missed because of it.

**If the clock was ahead and is set back**, a stored token can be ahead all the same. So
store `began` beside each token. While the clock is before that time, scan without a
token, accept the findings, leave the stored token as it is, since it can hold an
unfinished backlog, and tell the operator in each cycle. A scan without a token begins with
the newest 5,000 messages of the store, so older ones are not evaluated meanwhile. It ends
when the clock passes that time. If the clock was far ahead, delete the stored position to
accept the [gap](#resuming-opencode-scans) and go on.

Treat a stored token that `ResumeToken::parse` or the scan rejects in the same way: keep
it, scan without one, and report it. A newer or older build may read it.

## Canonical bound diagnostics

Codex canonical bound failures keep a typed, content-free field category and
bound dimension: `AcquisitionError::CanonicalBoundValidation { context }`, read
through `bound_context()` (absence means no bound diagnostic, not success).
`CanonicalValidation { code }` remains; both return `unbounded_value` from
`code()` and Display, and Debug holds only closed enums. Native accounting errors
keep their own codes. Event 3 adaptation stays the generic, source-atomic,
content-free `canonical_acquisition_failed`. `AcquisitionError`,
`BoundedReadError`, and `CanonicalBoundContext` are re-exported from core; adding
variants breaks exhaustive matches, so keep a wildcard arm.

## Inventory

The root inventory functions collect only what the host selects; nothing is
emitted by scans or CLI watch. 0.8.6 moved them from `telltale_core::inventory` to
the root.

- API: install snapshots and signal types,
  `collect_install_inventory_with_context`,
  `collect_install_inventory_with_sources`, `snapshot_to_event` (one Event 3
  inventory event) and `collect_mcp_inventory`. The host schedules passes;
  `DEFAULT_INSTALL_INVENTORY_INTERVAL_SECONDS` is the CLI's interval.
- MCP configuration: `collect_mcp_inventory` reads the files a host names
  (`McpInventoryInput::Configs`) or the known fixed paths under one root
  (`McpInventoryInput::FixedRoot`), without a workspace walk. It returns
  sanitized `McpInventoryObservation` values with a config path hash. A named
  config it cannot read, invalid JSON, and MCP TOML sections it recognizes but
  cannot parse are reported as observations with a `reason`. Limits:
  `FixedRoot` includes only paths whose metadata it can read, so a config
  under an unreadable directory yields nothing; TOML forms the line scanner
  does not recognize, such as inline tables or keys directly under a bare
  `[mcp_servers]` table, also yield no observation.
- Compatibility: `discover_mcp_inventory_servers(root)` also walks workspace
  configurations and returns raw `McpServerInventory` values whose `path` is
  host-local. A config it cannot read contributes no servers, so an empty list
  does not mean no configuration. Prefer `collect_mcp_inventory`.
- Build the `InstallInventoryContext` from host values, for example
  `InstallInventoryContext::for_profile(home, path_list, extra_extension_root)`;
  nothing is read from the process environment. 0.8.6 removed
  `InstallInventoryContext::current()` and the facade's
  `collect_install_inventory`, which read it.
- `InstallInventorySnapshot` is exhaustive and directly constructible, unlike the
  `#[non_exhaustive]` signal and observation structs.
- Projections are privacy-safe: local paths are hashed (`path_hash`), URL
  userinfo and credentials become `[redacted-url]`, command basenames are
  sanitized, and environment values and secrets are never emitted. No hidden
  directory walks.
- Bounds: 64 configuration candidates, 1 MiB accepted per file, a 4 MiB aggregate
  read budget, and 256 observations plus one content-free exhaustion observation.
  Each read reserves at most 1 MiB + 1 byte, including a one-byte overrun probe,
  capped by the remaining budget. Successful reads refund unused allowance,
  including the probe. Failed reads restore the full reservation because the
  reader returns no bytes; only accepted bytes stay charged. Unsupported
  identities read nothing. Reduced capacity can reject an otherwise valid file
  (`source_limit_exceeded`) without consuming the remaining budget; exhausted
  bounds report `mcp_inventory_limit_exceeded`, never partial content.
- MCP inspection is static and never connects to a server. Codex TOML handling
  is a bounded single-line subset (quoted sections, environment keys, arrays);
  unsupported MCP syntax yields an explicit unsupported outcome, and only
  unrelated multiline strings are skipped.
- Executables are named for the host platform: on Windows a bare name also
  matches `.exe`, `.com`, `.cmd`, `.bat`, and `.ps1`. Files are never run.
  `collect_install_inventory_with_sources` marks agents present from exact
  supported sources as `InstallConfidence::Partial`, without reading contents.

## Unstable surfaces

### Contextual investigation

Enable the `investigation` feature for the `investigation` module.
`investigation::SessionInvestigator::investigate_context` is an opt-in,
read-only, present-day reread around `ContextAnchor::Occurrence(OccurrenceId)` or
`ContextAnchor::TimelineIndex(usize)`, given a `ContextInvestigationRequest`
(consumed `Event3Record`, anchor, `before`, `after`, `ContextContent`). It is
separate from same-pass context; `investigate` stays content-free, and neither
`Pipeline` nor CLI scan/watch calls it.

- `investigation::OccurrenceId` names an action's anchor observation:
  `OccurrenceId::from_action_finding` takes the finding's validated
  `obs:v2:sha256:<64 hex>` observation ID, distinct from its optional replay
  identity. The ID covers adapter type and ID, coordinate kind and value,
  family, stage and child ordinal; content, paths, timestamps, titles and
  clocks are excluded. It is not authentication or an immutable-history claim,
  and unchecked strings cannot build one.
- Content switches default to false. Only user/assistant messages, non-result tool
  observations, and structural entries are kept; tool results (also command output
  stored as a user message), system/developer/
  tool messages, raw objects, paths, observation IDs, and evidence are excluded.
  Text comes from message content and text parts or canonical tool arguments
  (adapter-searchable arguments as fallback) and is
  [record text](privacy-model.md#action-and-hooks-record-text); a withheld
  entry's text is empty. Labels and
  links reuse the content-free timeline projection; a link may point outside the
  returned entries. One call with several later results links to the first of
  them, and each result links to the call.
- Each radius is at most 32, validated before I/O. Stored redacted text is at most
  16,384 bytes; on exhaustion the farthest neighbors lose text first (higher
  index first on ties), keeping structure and anchor text. An excluded anchor,
  including a tool result, still yields `Found`, possibly empty.
- Resolution uses the exact source/session boundary of `investigate`. Occurrence
  anchors match the exact `observation_id`; zero or multiple matches return
  `occurrence_absent` or `ambiguous_occurrence`, with no fallback. A timeline index
  is today's order, not proof that history is unchanged; out of range returns
  `timeline_index_absent`. OpenCode is deferred.

## Removed surfaces

- 0.8.6 removed the event-only `scan_sources` and `scan_root` (session Event 3
  without actions is `scan_sessions`), the
  `scan_*_with_occurrences` scans with `DetectionOccurrence` and
  `SourceScan::occurrences`, and the public `inventory`, `provenance`,
  `rule_resolution`, `canonical_runtime` and `session_records` modules. The
  [0.8.6 migration guide](migrations/0.8.6.md) gives each replacement.
- `detect_records` and `evaluate_session` (Rule v1 over caller-built
  `NormalizedRecord`s) and the core re-exports used only by them are removed.
  Evaluate native session sources with detailed scans instead; synthetic tests
  can write a small native fixture (for example Codex JSONL) and scan it with
  `scan_sources_detailed`.

## Out-of-process path

`Pipeline` yields values; the public out-of-process path is terminal Event 3 →
durable JSONL → a future vendor-neutral local collector transport. Event 3 is
independent of transport: sink identity, transport, delivery policy, and
persistence role are separate, a local IPC transport may be `BestEffort`, and a
durable transport need not be HTTP. There is no collector protocol or plugin
ABI, and JSONL-only is not the final architecture. `LocalEventFeed` (the
`local-event-feed` feature) supports bounded read-only polling
of local Event 3 JSONL; see
[telemetry/output](telemetry-output.md#runtime-neutral-local-journal-polling).
Analyzer extensions are a separate future protocol and are not implemented.

## Supported item index

Every item at the `telltale_core` root of a default build, one row each.
Fields, variants and methods belong to their item; rustdoc documents each one.
Items behind optional features are classified in
[surface classification](#surface-classification).

### Configure

| Item | Use |
| --- | --- |
| `Pipeline` | The compiled pipeline. `builder`, `rule_count`, `rule_packages`, `skipped_overrides`, `rule_catalog`, `rule_catalog_document`, `effective_configuration`, `semantic_provenance`, `producer_provenance_manifest`, `risk_thresholds`, the detailed scans, `scan_sessions` and `read_session_records`. `Send + Sync`; build once. |
| `PipelineBuilder` | Rule content and options: `rules_document`, `policy_document`, `rule_package`, `organization_rules_document`, `labeled_organization_rules_document`, `override_document`, `labeled_override_document`, `without_bundled_defaults`, `without_community_rules`, `skip_unknown_override_rules`, `risk_thresholds`, `session_scoring`, `max_source_bytes`, `build`. See [replacing rule content](#replacing-rule-content). |
| `SessionScoring` | How a session event adds up its matches: `Additive` (default) or `Related`. |
| `PipelineError` | Typed build, scan and read errors; see [typed pipeline errors](#typed-pipeline-errors). |
| `CompilationError` | Why compilation was rejected: rule content, canonical compilation, bundled content or effective configuration. |
| `BundledContentError` | Content shipped with the build failed to load. |
| `ClockError` | The batch clock could not be formatted. |
| `RuleContentError` | Rule content `build` rejected: a closed code and the input it concerns. |
| `RuleContentErrorCode` | The closed reasons of `RuleContentError`. |
| `RuleCompileError` | Why canonical compilation rejected loaded rule content. |
| `SkippedOverride` | An override that named no loaded definition, from `Pipeline::skipped_overrides`. |
| `COMMUNITY_PACKAGE_ID` | `telltale.community`, the embedded community package ID. |
| `RulePackageSummary` | One compiled package, from `Pipeline::rule_packages`. |
| `RuleCatalogEntry` | One catalog definition as a Rust value; see [bundled rule catalog](#bundled-rule-catalog). |
| `RuleCatalogKind` | Rule, modifier or process-chain rule. |
| `bundled_rule_catalog` | The bundled content's catalog without building a pipeline. |
| `rule_catalog_document` | `bundled_rule_catalog` as a `RuleCatalogV2` document. |
| `RuleCatalogV2` | Rule catalog v2 wire document. |
| `RuleCatalogEntryV2` | One catalog v2 entry. |
| `RuleCatalogRelatedV2` | A Sigma `related` entry. |
| `RuleCatalogLogSourceV2` | A Rule v2 `logsource`. |
| `RuleCatalogError` | Strict catalog readback error. |
| `RULE_CATALOG_V2_ID` | Catalog v2 schema ID. |
| `RULE_CATALOG_V2_SCHEMA` | Catalog v2 JSON Schema. |
| `EffectiveConfigurationV1` | What the pipeline loaded and why; see [effective configuration](#effective-configuration). |
| `EffectivePackageV1` | One compiled package. |
| `PackageOriginV1` | Embedded or supplied. |
| `EffectiveDocumentV1` | One supplied document. |
| `DocumentKindV1` | Organization, explicit, override or policy. |
| `EffectiveDefinitionV1` | One loaded definition. |
| `DefinitionKindV1` | Rule, modifier or process-chain rule. |
| `DisabledByV1` | What turned a definition off. |
| `RuleTierV1` | Rule content tiers. |
| `AppliedOverrideV1` | One applied override entry. |
| `EffectiveConfigurationError` | Strict readback error. |
| `EFFECTIVE_CONFIGURATION_V1_ID` | Effective configuration schema ID. |
| `EFFECTIVE_CONFIGURATION_V1_SCHEMA` | Effective configuration JSON Schema. |
| `EFFECTIVE_CONFIGURATION_MAX_INPUT_BYTES` | Readback input bound. |
| `SemanticProvenance` | The effective semantic identity; see [replay identity and semantic provenance](#replay-identity-and-semantic-provenance). |
| `ProducerProvenanceOptions` | Resolved producer choices for `Pipeline::producer_provenance_manifest`. |
| `ProducerProvenanceManifestV1` | Producer provenance manifest. |
| `Event3ContractIdentity` | The Event 3.0 contract a manifest names. |
| `ProducerRuleProvenance` | Effective rule identity. |
| `ProducerRiskThresholds` | Severity thresholds in a manifest. |
| `ProducerOperationalAlertThresholds` | Operational alert thresholds in a manifest. |
| `ProducerSuppressionProvenance` | Effective suppression identity. |
| `ProducerSuppressionState` | Whether suppression is configured. |
| `ProducerFeatureSwitches` | Producer options that alter output. |
| `ProducerProvenanceError` | Manifest validation error. |
| `DEFAULT_INSTALL_INVENTORY_INTERVAL_SECONDS` | One day, the default inventory interval. |

### Locate

| Item | Use |
| --- | --- |
| `discover_sources` | Supported sources under a root; fails on unreadable directories. |
| `discover_sources_best_effort` | The same, skipping what cannot be read. |
| `discover_watch_roots_for_clients` | Directories to watch for selected clients. |
| `DiscoveryRoot` | What discovery searches: a directory (any `&Path`) or a `ProfileRoots`. |
| `ProfileRoots` | A user profile the host resolved: home plus the relocation and override settings to honor. Nothing is read from the environment. |
| `profile_setting_names` | Every setting name a `ProfileRoots` can supply for the supported sources. |
| `DiscoveryError` | Discovery failure. |
| `Source` | One source: client, kind, source ID and path. |
| `ClientId` | A supported client. |
| `SourceKind` | A source's container format. |
| `path_hash` | The `source_path_hash` of a path, as Event 3, action records and inventory carry it. |

### Inspect

| Item | Use |
| --- | --- |
| `collect_install_inventory_with_context` | Install inventory under an explicit context; see [inventory](#inventory). |
| `collect_install_inventory_with_sources` | The same, adding discovered session stores. |
| `snapshot_to_event` | The Event 3 inventory event for a snapshot. |
| `InstallInventoryContext` | Where install inventory looks. |
| `InstallInventorySnapshot` | One inventory pass. |
| `AgentInstallObservation` | One agent's evidence. |
| `InstallConfidence` | Confirmed, partial or absent. |
| `InstallSignal` | One checked signal. |
| `collect_mcp_inventory` | Bounded MCP configuration inventory from explicit input. |
| `McpInventoryInput` | Explicit files or fixed paths under one root. |
| `McpConfigInput` | One explicit configuration file. |
| `McpInventoryObservation` | One sanitized server or failure. |
| `McpInventoryState` | Supported, unsupported or error. |
| `discover_mcp_inventory_servers` | Compatibility: raw server values, including workspace configurations. |
| `McpServerInventory` | Compatibility: one raw server; `path` is host data. |

### Scan

| Item | Use |
| --- | --- |
| `DetailedEvaluationOptions` | Context, linked download score and process-chain options. |
| `ContextOptions` | Same-pass context neighbors; see [same-pass context](#same-pass-context). |
| `DEFAULT_ACTION_DOWNLOAD_LINK_SCORE` | The canonical linked download score, 50. |
| `ResumeToken` | Opaque resume position; see [resuming OpenCode scans](#resuming-opencode-scans). `from_earliest` gives the one to [read a whole store](#reading-a-store-for-the-first-time) from. |
| `ResumeTokenError` | A persisted token that does not parse. |
| `ScanControl` | Optional deadline and cancellation flag for the `*_controlled` scans; see [bounded work](#bounded-work). |
| `ScanStop` | Why a controlled scan stopped: cancelled or deadline exceeded. |
| `ControlledScan` | A controlled batch: finished and interrupted scans, the stop and the sources not started. |
| `SourceScan` | One source's result; see [source outcome](#source-outcome). |
| `SourceScanFailure` | Why a source failed; `capacity_exceeded()` selects the [session-only](#session-only-scans) fallback. |
| `SourceFailureStage` | The stage a source failed at. |
| `SourceRetry` | When it can help to scan a failed source again. |
| `UnreadableSource` | Why a source could not be read at all. |
| `SourceCoverage` | Whole source or partial. |
| `EvaluationCompletion` | Complete or visibility limited. |
| `VisibilityLimit` | Why an evaluation is visibility limited. |
| `OutputOmissions` | Matches without evidence, omitted or shortened action records, omitted process events, observations not read for actions, actions without a session-record link, and whether activity is missing; see [busy sources](#busy-sources) and [sources that still fail](#sources-that-still-fail). |
| `QuarantinedUnit` | A native unit a scan excluded. |
| `BoundedUnit` | A native unit evaluated with a replaced value. |
| `BoundedTarget` | The tool field a value was replaced in. |
| `AcquisitionError` | Why a source could not be acquired; see [canonical bound diagnostics](#canonical-bound-diagnostics). |
| `BoundedReadError` | Why a bounded read failed. |
| `CanonicalBoundContext` | The field category and bound of a bound failure. |
| `CanonicalFieldCategory` | Closed canonical field categories. |
| `BoundDimension` | Closed canonical bounds. |
| `ProcessingError` | Closed processing failure codes. |
| `ObservationError` | Canonical observation validation failure. |
| `ValidationCode` | Closed validation codes. |
| `ObservationFamily` | An observation's family. |
| `ObservationStage` | An observation's stage. |

### Consume actions

| Item | Use |
| --- | --- |
| `ActionFinding` | One action; see [action findings](#action-findings). |
| `ActionFindingKind` | Atomic or correlation. |
| `ActionCoordinate` | The action group's coordinate. |
| `CanonicalActionFinding` | A native finding behind an action. |
| `ActionContribution` | One contribution to the promotion score. |
| `ActionRemainder` | What an action comes to without the rules a host set apart. |
| `ActionEvidence` | One redacted evidence excerpt; see [evidence](#evidence). |
| `ActionContextEntry` | One same-pass context neighbor. |
| `ActionContextKind` | User message, assistant message or tool call. |
| `ReplayIdentity` | Conditional replay identity. |
| `SessionRecordLink` | The session record an action came from; see [from an action to its record](#from-an-action-to-its-record). |
| `DestinationFacts` | Upload destination facts. |
| `Severity` | Finding and action severity. |
| `ActionRecordV1` | `telltale.action.v1` wire record; see [host wire and durable handoff](#host-wire-and-durable-handoff). |
| `ActionRecordV2` | `telltale.action.v2` wire record. |
| `ActionRecordContribution` | Record contribution. |
| `ActionRecordEvidence` | Record evidence. |
| `ActionRecordHighlight` | Record evidence highlight. |
| `ActionRecordFinding` | Record native finding. |
| `ActionRecordContext` | Record context neighbor. |
| `DeliveryCheck` | What `check_delivered` of a record found, and the entries to store. |
| `DeliveryNews` | New, more than before, content unknown, or known. |
| `ActionRecordError` | Strict record readback error. |
| `ActionRecordErrorCategory` | Its category. |
| `ACTION_RECORD_V1_ID` | Action record v1 schema ID. |
| `ACTION_RECORD_V1_SCHEMA` | Action record v1 JSON Schema. |
| `ACTION_RECORD_V2_ID` | Action record v2 schema ID. |
| `ACTION_RECORD_V2_SCHEMA` | Action record v2 JSON Schema. |
| `ACTION_RECORD_MAX_INPUT_BYTES` | Readback input bound. |

### Consume session records

| Item | Use |
| --- | --- |
| `read_session_records` | One page of redacted session records; see [session records](#session-records). |
| `SessionRecordOptions` | Session, cursor, bounds and content. |
| `SessionRecordContent` | Which text a page carries. |
| `SessionRecordPage` | One page and its cursor. |
| `SessionRecord` | One record. `output_in_user_message()` marks a tool result that is a user message. |
| `SessionRecordKind` | What a record is. |
| `SessionRecordInjection` | How a user message is known to be the harness's own text. |
| `SessionRecordText` | How much of each record's text a page returns: cut to a size, or whole. |
| `SessionRecordReadError` | A closed read failure. |
| `SESSION_RECORD_CURSOR_CHANGED` | The code of a cursor whose record is no longer the one returned. |
| `DEFAULT_SESSION_RECORD_MAX_BYTES` | Default per-record text bound. |
| `DEFAULT_SESSION_RECORD_MAX_RECORDS` | Default records per page. |
| `DEFAULT_SESSION_RECORD_MAX_TOTAL_BYTES` | Default text per page. |
| `MIN_SESSION_RECORD_BYTES` | Smallest per-record bound. |
| `MAX_SESSION_RECORD_BYTES` | Largest per-record bound. |
| `MAX_SESSION_RECORD_MAX_RECORDS` | Largest records-per-page bound. |
| `MAX_SESSION_RECORD_MAX_TOTAL_BYTES` | Largest per-page bound. |
| `MAX_SESSION_RECORD_SOURCE_BYTES` | Largest source a read accepts. |

### Consume Event 3

| Item | Use |
| --- | --- |
| `Event` | Native Event 3.0 as built; serialization applies the privacy policy. |
| `Evidence` | Native event evidence. |
| `TimelineAnchor` | Native timeline anchor. |
| `ResponseMetadata` | Native response guidance. |
| `ProcessContext` | Native process-chain context. |
| `RiskContribution` | One validated risk contribution. |
| `RiskContributionType` | Its kind. |
| `RiskAccountingError` | Risk validation error. |
| `RiskThresholds` | Severity bands. |
| `OperationalAlertConfig` | Operational alert limits. |
| `Event3Record` | Strict reader of one terminal Event 3.0 object; its family and field types are in `telltale_schema::event`. |
| `Event3ConsumerError` | Strict reader error; `category()` is a `telltale_schema::event::Event3ErrorCategory`. |

### Consume Hooks records

| Item | Use |
| --- | --- |
| `hooks_record` | The Hooks record wire module (`telltale_schema::hooks_record`), with every block and vocabulary type. |
| `HooksRecordV1` | Strict reader of one Hooks JSONL record. |
| `HooksRecordKind` | What a record describes. |
| `HooksRecordError` | Strict reader error. |
| `HooksRecordErrorCategory` | Its category. |
| `HOOKS_RECORD_V1_ID` | Hooks record schema ID. |
| `HOOKS_RECORD_V1_SCHEMA` | Hooks record JSON Schema. |
| `HOOKS_RECORD_MAX_INPUT_BYTES` | Readback input bound. |

## Rust API evolution

- `PipelineError`, `SourceScan`, `ActionFinding`, `ActionFindingKind`,
  `VisibilityLimit`, and the other action DTOs are `#[non_exhaustive]`: use
  wildcard arms, struct rest patterns, or accessors. `EvaluationCompletion` is a
  deliberately closed two-variant enum. Constructible inputs such as `Source` and
  `InstallInventorySnapshot` stay exhaustive. `SessionRecordOptions` and
  `SessionRecordContent` are `#[non_exhaustive]` inputs: start from `Default`
  (or a `SessionRecordContent` constructor) and set fields.
- Other public APIs in `telltale-schema`, `telltale-sources`, `telltale-detect`,
  and `telltale-rules` are usable foundations without a blanket compatibility
  promise. Canonical Observation v2 and Detection v2 are semantic contracts, not a
  source-adapter or detector plugin ABI. Rule v2 documents are supported
  content regardless of the `telltale-rules` Rust API; Rule v1 documents no
  longer load. The `rule_v1`, `RuleV1*` and `compat.v1.*` names that remain
  name the compiled rule form, not an authoring format.
- `telltale-detect` works without source I/O when its default `source-io` feature
  is disabled.
- Public visibility alone does not authorize removing these modules or weakening
  their behavior. If you need a lower-level API stabilized, open an issue first.

This repository stays vendor-neutral: downstream product types, names, or
behavior do not belong in the embedding API.
