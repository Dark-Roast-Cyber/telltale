# Design note: embedding surface for 0.9 (provisional)

Status: proposal, not accepted. Tracking issue: the 0.9 embedding epic.

This note states the problem and the goals. The directions below are
starting points, not decisions. Whoever implements this work should first
review how the downstream embedding host actually calls Telltale today and is
free to change or drop any proposal here that the real usage does not support.

## Problem

`telltale-core` is consumed in process by a downstream host agent, and it
should stay embeddable in other products too. Today an embedder meets:

- A wide facade. `crates/telltale/src/lib.rs` exposes 13 public modules and
  about 47 re-exported items from five crates. `docs/embedding.md` needs a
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
- Git-revision pinning instead of semver from a registry.

## Goals

1. A host can read one small module and know everything it may rely on.
2. Two pipelines with different settings coexist in one process with no
   interference, and a pipeline never prints, exits or reads the environment.
3. Every ambient input (paths, home, data directories, project config) is
   injectable, with a default resolver the CLI uses.
4. A host can evaluate a tool call it holds in memory, before and after
   execution, with the same rules and verdicts the scanner produces.
5. A host can bound a scan in time and cancel it.
6. Breaking changes land together in 0.9.0 with a migration guide, and the
   supported surface is semver-checked from then on.

## Non-goals

- Downstream product names, types or behavior in this repository.
- A plugin ABI, a collector protocol or production Event 4.
- Changing Event 3.0, Rule v2 or the action record schemas.

## Proposed direction (change it if the real usage says otherwise)

### Step 0: usage inventory

Before any API change, list every `telltale_core`, `telltale_discover`,
`telltale_sources` and `telltale_schema` item the downstream host uses, how it
builds pipelines, which threads call them, and what it does with findings and
records. Record the result (item names only, no product details) in the epic.
The new surface is that list plus what goals 2 to 5 need, nothing more.

### Shape sketch (illustrative only)

```rust
// One module, re-exported at the crate root.
pub mod embed {
    pub struct Pipeline;           // Send + Sync, no global state
    pub struct PipelineBuilder;    // thresholds, rules, resolver, limits
    pub trait HostEnvironment;     // home, data dirs, project config roots
    pub struct ScanControl;        // deadline + cancellation token
    // scans -> SourceScan / ActionFinding / ActionRecordV2 (unchanged types)
    // evaluate_call(...) -> CallVerdict  (see host-fed evaluation)
    // diagnostics returned as values, or emitted through `log`/`tracing`
}
```

Everything outside `embed` becomes `#[doc(hidden)]`, moves behind an
`unstable` feature, or stays in its lower crate without a promise.

### Thresholds and caches

Thresholds become a builder setting carried by the pipeline. The global
setter stays only as the CLI's default during 0.9 and is then removed.
Regex caches become per-pipeline (they are compiled at build time anyway), or
stay global with poisoning handled without `.expect`.

### Ambient inputs

A `HostEnvironment` (name illustrative) trait supplies every path the library
reads today. `DefaultEnvironment` reads the process environment and is what
the CLI passes. Library crates stop calling `std::env` directly; a test or
lint keeps it that way.

### Hooks as an opt-in feature

`hooks` stops being a default feature of `telltale-core`. The CLI enables it.
The daemon path that can call `process::exit` stays CLI-only.

### Host-fed evaluation

See the host-fed evaluation issue. The open question is whether the host
passes native records (smallest change, reuses acquisition) or a typed
call (cleaner, but a second input path that must match acquisition exactly).

## Breaking changes and versioning

Per `docs/versioning.md`, breaking and additive maturity work go to the next
minor line. Everything here targets 0.9.0. Compatible pieces (classification
of the Hooks API in the docs, no-stderr in the discover crate) can ship in an
0.8.x patch first if useful.

## Acceptance (epic level)

- The embedding consumer test builds two pipelines with different thresholds
  in one process, runs them on two threads, and observes no stderr output and
  no environment reads (checked with an injected environment).
- `cargo semver-checks` runs in CI against the supported surface.
- `docs/embedding.md` describes the surface in one table row per item, and
  `docs/migrations/0.9.0.md` lists every removed or renamed item.

## Open questions

- Does the host need the Hooks engine in process, or only scans and records?
- Does the host need session records and full transcripts, or only findings?
- Is async needed, or is a blocking API on a host-owned thread enough?
- Which crates should be published, and under which names?
