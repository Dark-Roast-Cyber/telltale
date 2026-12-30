# Versioning and Releases

Telltale uses Semantic Versioning for the CLI and Cargo packages, with a
conservative policy for the `0.x` development series. Git tags, GitHub Releases,
and Cargo package versions use the same version number and the `v<version>` tag
format.

## Current Series

- `v0.8.6` is the current stable GitHub Release; `v0.8.5` is the previous stable.
  The 0.8 line replaces Rule v1 with Rule v2; see the
  [0.8.0 migration guide](migrations/0.8.0.md) before upgrading from 0.7.x, and
  the [0.7 migration guide](migrations/0.7.0.md) before upgrading from 0.6.x.
- `v0.8.6` is a patch release tagged at
  `b3f904d5aeeb9e2c5a594beb679c009c8454c65c`. By maintainer decision it
  carries breaking embedding API changes, which the
  [SemVer policy](#semver-policy) assigns to the next minor line; see the
  [0.8.6 migration guide](migrations/0.8.6.md) and the
  [CHANGELOG](../CHANGELOG.md). For verification results and open
  qualification gates, see the
  [v0.8.6 Release](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.8.6)
  and the [release qualification issue](https://github.com/Dark-Roast-Cyber/telltale/issues/513).
- `0.9.0` is in release candidates.
  [`v0.9.0-rc.1`](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.9.0-rc.1)
  is a prerelease tagged at `f634ee563a1723641277583ae3dda0343306802c`. The workspace
  is prepared at `0.9.0-rc.2`, which is unpublished source preparation. Stable
  `v0.9.0` requires separate qualification and a reviewed stable-version
  promotion. See the [0.9.0 migration guide](migrations/0.9.0.md).
- `v0.8.2` was tagged at `b47c651efa563f2e4cc9398885221c8bffc73630` but has
  no Release: its release workflow stopped at the dependency audit, before
  any build, because crates.io had yanked serde 1.0.229. The tag is not
  reused; 0.8.3 contains its changes.
- The 0.8 candidates were `v0.8.0-rc.1` and `v0.8.0-rc.2`; the final 0.7.0
  prerelease was `v0.7.0-rc.4`. Each release's source SHA, artifacts
  and qualification results are recorded on its
  [GitHub Release](https://github.com/Dark-Roast-Cyber/telltale/releases)
  and the release qualification issue. Candidate evidence does not replace
  verification of the stable release's exact source and artifacts.
- Earlier lines: `v0.5.0`, `0.4.0` (unpublished; folded into
  `0.5.0`), `0.3.0`, `0.2.0`, and `v0.1.0` (first public binary release).
- Published tags, Releases and assets are immutable, including failed or
  superseded candidates. A further tagged candidate uses the next unused RC
  version; a candidate is never reused or mutated.
- Package version identifies the release line; the full Git SHA plus archive
  and binary SHA-256 identify an exact artifact. Neither version output nor a
  package build proves official release provenance.
- Event3 schema version stays `3.0` and the rule format is versioned by its own
  name (Rule v2, a [Sigma profile](rule-format.md)); neither follows the package
  version.
- Published v0.7.5 contains six functional Cargo packages: `telltale-schema`,
  `telltale-rules`, `telltale-sources`, `telltale-detect`, `telltale-core`, and
  `telltale-cli`. `telltale-discover`, for independent local inventory and
  shared filesystem discovery, shipped with 0.8. It is in the current
  publication order and is not part of the published v0.7.5 artifacts.
- **Crates.io name warning:** The package named `telltale` is an unrelated
  active session-types crate. It is not this project; the embedding package is
  `telltale-core` and its Rust import is `telltale_core`.
- `telltale` is the sole runtime executable and `telltale-*` is the canonical
  release asset naming. Runtime paths use `telltale-events.jsonl` and
  `telltale-state.json`; runtime configuration uses `TELLTALE_*` names only.
  Unknown inherited non-canonical variables are ignored. Current builds
  do not provide migration commands. See the
  [state and journal contract](migration-contract.md) for handling older files.
- `1.0.0` waits until the public CLI, embedding APIs, event contract, and
  configuration behavior are stable enough for explicit compatibility promises.

## Rust Toolchain Policy

Telltale is built, tested and released with the toolchain pinned in
`rust-toolchain.toml`. The CLI promises no minimum supported Rust
version (MSRV); build it with that toolchain.

The embedding crates (`telltale-schema`, `telltale-rules`, `telltale-discover`,
`telltale-sources`, `telltale-detect` and `telltale-core`) declare
`rust-version = "1.89"`. The floor was 1.88 so their
dependency graph could use patched `time` releases (`>=0.3.47`); 1.89 is the
release that carries the `hooks` feature of `telltale-core` (see the
[changelog](../CHANGELOG.md)). Every full CI run (the `Embedding MSRV` job) checks
the independently locked external consumer, in all eight feature combinations
(hooks off, the default, and on, with the SQLite readers, the optional feeds
and `investigation`),
on exactly Rust 1.89.0 on Linux and Windows, and on macOS for pushes to `main`
(`make embedding-msrv-check`).
That lock holds the newest dependency releases Rust 1.89 can build
(`make embedding-lock-update`). A host on an older Rust than current stable should
resolve with Cargo's
`incompatible-rust-versions = "fallback"` (the default with resolver 3) so that
Cargo selects dependency releases its toolchain can build. Raising the embedding
MSRV is a breaking change for the next planned minor line and is recorded in the
changelog and migration guide.

## SemVer Policy

Before `1.0.0`, Telltale applies a stricter policy than the minimum SemVer
allowance for `0.y.z` versions:

| Change | Version | Examples |
| --- | --- | --- |
| Compatible fix | Patch within the applicable supported minor line | Bug fix, documentation, packaging, test-only change, or compatible detection improvement |
| Additive maturity work | Next planned minor line | New compatible capability or API that does not invalidate existing consumers |
| Breaking change | Next planned minor line | Removed or changed public API, incompatible CLI/config behavior, or incompatible event/rule contract |
| Stable compatibility commitment | Major (`1.0.0`) | Public interfaces are sufficiently settled for documented compatibility guarantees |

### API compatibility check

`make semver-check` compares the public API with the reviewed baseline in
`scripts/semver-baseline`, a stable tag or full commit. Every comparison uses
[`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks)
(the version pinned in the `Makefile`; `make semver-tools` installs it) with
patch rules, so a version bump does not permit a break. It checks:

- Every root name the baseline documents still resolves: an external crate
  imports each through `telltale_core`. The names in its
  [supported item index](embedding.md#supported-item-index) must resolve with
  default features, with `opencode-sqlite` and with `local-event-feed`; the
  names in its `local-event-feed` row, with that feature. `cargo-semver-checks`
  does not follow a re-export into another crate, so this catches a removed
  root re-export, or one moved behind a feature. A missing or malformed index
  or row fails the check.
- The `telltale-core` API with its default features, then with each supported
  optional feature added: `opencode-sqlite` and `local-event-feed`. Unstable
  and not-an-API features are not checked.
- The whole API of the crates the root re-exports from, with their default
  features: `telltale-schema`, `telltale-discover`, `telltale-rules`,
  `telltale-sources` and `telltale-detect`. This catches a changed field or
  method of a re-exported type. It is a conservative review gate: a finding
  in one of their other public items needs review, but does not make those
  crates a supported API.

The baseline must be an ancestor of `origin/main`, so a branch cannot name its
own head; a missing, unavailable or unmerged baseline fails the check. The
check has no exceptions. Any intentional incompatible change, including one the
review gate reports, needs a separately reviewed compatibility transition before
it merges; the pull request that makes the change cannot move the baseline for
itself. After each stable release, move the baseline to that release's tag in
its own reviewed change.

`make semver-self-test` removes `Pipeline::scan_sources_detailed` from a copy
of the committed tree, moves that copy to the next minor version (a release
candidate such as `0.9.0-rc.1` moves to `0.10.0`) and requires the check to
fail on it, so a check that cannot detect a removal fails too.

CI and the release workflow run the same check and self-test. In the release
workflow they run in their own job with read-only repository access, apart from
the job that can create attestations, and both the build and the GitHub
Release wait for it.

## Versioned Surfaces

The Cargo/package version is not the version of every data contract:

- **Package and CLI version:** the workspace root and library crates
  move in lockstep. Internal workspace dependency requirements must be updated
  together. The root binary and library crates use the same release version.
- **Event schema version:** `schema_version` and versioned identities such as
  Event 3.0 and `obs:v2` describe data compatibility independently of the Cargo
  version. Change them only when the event contract changes.
- **Experimental tool inventory:** `telltale.inventory/v1` shipped with 0.8.
  It is separate from Event3, with its own pinned `catalog_revision`. It
  reports metadata indicators, not installation or usage totals; see the
  [inventory guide](../crates/telltale-discover/README.md). It is not part of
  the published 0.7.5 contract.
- **Configuration version:** configuration documents such as `version: 1` have
  their own migration rules. A package release does not automatically change a
  configuration version.
- **Native scanner state version:** standalone persisted state declares
  `state_schema_version: "1.0"`. This version does not load or rewrite legacy
  unversioned state or baseline schema 1 or 2. Published v0.7.0 and v0.7.1 retain
  `telltale migrate state`; that command does not migrate historical events.
  Event relocation on that binary is the separate `telltale migrate events`
  command and does not rewrite Event 1.0 or 2.0 records as Event 3.0.
- **Rule language and bundled rules:** Rule v1 content is the format of the
  0.7 line; the 0.8 line replaces it with [Rule v2](rule-format.md), and Rule v1
  documents no longer load, as a reviewed minor-release change (see the [0.8.0 migration guide](migrations/0.8.0.md)). Removing syntax, changing evaluation meaning incompatibly,
  or invalidating existing rule documents requires a separately reviewed minor
  release rather than a routine patch batch.

The 0.7 embedding facade changes are listed in the
[migration guide](migrations/0.7.0.md#rust-embedding-changes-since-rc1); the
[embedding contract](embedding.md#contract-at-a-glance) is not a stable API
freeze or a promise for lower-level modules.

## Release Process

### Authoritative version gate

`make version-consistency-check` checks all Cargo workspace members, inherited
versions, exact internal requirements (including optional, target, dev and build
dependencies), and member lock entries, and tests the gate's own failure cases.

- `--pre-tag` validates a prospective candidate tag, including its required
  absence.
- Plain `--tag` is the release-workflow mode and permits its exact tag at HEAD.
- `--publication-order` and `--check-publication-order` validate the Cargo graph
  for post-publication metadata checks without requiring Git history or an
  absent tag.
- An RC tag requires the **full matching RC package version** (for example
  `v0.8.0-rc.1` with package `0.8.0-rc.1`).

Fetched immutable stable Git tags are the published-version floor; no
latest-release constant or live GitHub lookup is used. CI uses a full-history
checkout; before local release review, fetch trusted origin history and tags.
Shallow history or no prior stable tag fails closed. Development must be newer
than every stable tag, including one whose Release creation failed, and must not
reuse an already-tagged exact RC version. Offline checks cannot discover remote
tags that have not been fetched.

The same implementation runs in CI, `release-tag-review` (and therefore
`release-preflight`), and the release workflow before builds and publication.
The native verifier selects a reviewed checked-in pin for the requested
published tag and verifies existing artifacts; it never creates or modifies
them.

### Authorized release preparation

1. Release only from a reviewed commit on `main`.
2. Update the workspace package version and every internal workspace dependency
   version together. For stable promotion from an accepted RC, prepare that
   reviewed reversible stable-version commit before final preflight; it is not
   itself tagging or publication.
3. For an RC, prepare matching `<minor>.0-rc.N` package metadata, then use the
   exact matching `v<minor>.0-rc.N` tag only after authorization. The tag, Release
   metadata, archive names, checksums, attestations, and installer selection
   are immutable evidence; a validation-relevant change requires the next
   reviewed RC.
4. Update public release notes with capabilities, fixes, compatibility impact,
   and operator impact.
5. Run `make release-preflight` against the exact reviewed version commit while
   the matching `v<version>` tag is still absent, and review the staged/public
   file boundary.
6. Create the matching `v<version>` tag only after preflight, artifact-boundary,
   and GitHub publication-prerequisite gates pass.
7. Wait for the release workflow, then inspect the published artifacts and
   checksums before reporting the release complete.

## Crates.io Publication

Crates.io publication is a separate later distribution action from stable
GitHub tagging and GitHub binary Release. Deferring it does not block a stable
GitHub Release and does not weaken Cargo package-readiness gates. When it is
attempted, these requirements are mandatory.

Publish functional packages only after `cargo package --list`, package-boundary
checks, and a workspace-independent consumer build pass. Obtain the
authoritative graph-derived order with
`python3 scripts/version-consistency-check --publication-order`. It currently is:

1. `telltale-schema`
2. `telltale-discover`
3. `telltale-rules`
4. `telltale-sources`
5. `telltale-detect`
6. `telltale-core`
7. `telltale-cli`

`telltale-sources` depends on `telltale-discover`, so `telltale-discover` must be
published before it. `make package-manifest` checks its own package order
against the same dependency graph. `telltale-inference` is not published.

`make package-publish-dry-run`, which full CI runs and the release workflow
requires, packages all seven crates in that order with
`cargo package`. Cargo verifies each one against the others through a
temporary local staging registry. It then runs `cargo publish --dry-run`,
which uploads nothing. Neither step checks crates.io name availability or
ownership, and neither publishes; those remain separate gates.

Each run builds in new temporary target and build directories under `TMPDIR`,
removed when it ends; it ignores `CARGO_TARGET_DIR` and a configured
`build.build-dir`. Cargo would otherwise reuse
an earlier build or extracted source of a staged crate with the same name and
version after its source changed. Point `TMPDIR` at a disk with room for a full
build. Each run leaves a small extracted copy of the staged crates in Cargo's
registry source cache.

A first crates.io version must equal the current workspace version, and a
published version cannot be republished. Recheck registry ownership and name
availability immediately before publication, then publish in the gate's order,
waiting after each until it resolves from the index without a local patch.
After all seven are available, remove every local `patch.crates-io` override and
confirm the clean consumers and CLI installation using only pinned
`=0.9.0-rc.2` registry dependencies while that remains the workspace package
version. Advance that pin with each reviewed lockstep package version. Do not
declare publication complete before those unpatched checks pass, and do not
publish credentials or local release state.

## Pre-Releases

Candidates use `<minor>.0-rc.N` (a canonical nonnegative integer N without
leading zeros), only when external validation is useful. A pre-release tag and
package version must match exactly, and pre-releases carry no stable
compatibility guarantees. GitHub Release metadata sets `prerelease=true`; an RC
is never made the latest stable Release.

The installer keeps no-argument selection on `releases/latest`, while
`--release-tag v<minor>.0-rc.N` selects and validates one exact published
candidate before any user install or schedule mutation. `--from-source` uses that
same exact tag, validates its archive provenance, resolves its immutable commit,
and builds that source revision. Neither an RC workflow nor the stable GitHub
Release workflow publishes crates.
