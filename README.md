# Telltale

<img src="telltail.png" alt="Telltale logo" width="144" />

Telltale detects risky activity in AI coding-agent sessions. It reads supported
local stores, applies deterministic rules, and produces redacted evidence for
investigation and alerting. Run it as a CLI or embed the pipeline in Rust.

[Releases](https://github.com/Dark-Roast-Cyber/telltale/releases) ·
[Documentation](docs/README.md) ·
[Security](SECURITY.md) ·
[Agent Archaeology](https://agentarchaeology.ai/)

## Quick start

Try a checkout with synthetic session data. This scan does not write events or
scanner state:

```sh
cargo run --locked --bin telltale -- scan --once --dry-run --no-local-config --root tests/fixtures/session_stores
```

For an installed binary, see the [install guide](docs/install.md).
On Linux, `./scripts/install-telltale --no-timer` installs the latest stable
release. See [controlled deployment](docs/controlled-deployment.md) to test an
exact development build. [Platform support](docs/platform-support.md) lists
what works on Linux, macOS and Windows and how each item is verified.

## What it does

- **Scan and [watch](docs/install.md#optional-watch-mode).** Analyze supported
  session stores once or continuously.
  The [source validation matrix](docs/source-validation-matrix.md) shows
  fixture coverage, live validation, and known gaps for each store.
- **Inspect and forward.** Review [Event 3.0](schemas/event.schema.json) JSONL
  locally, or [forward telemetry](docs/telemetry-output.md) to a SIEM.
- **Tune detection.** The default rules are built in; run
  `telltale rules export-default` to inspect or fork them (source:
  [`tool-call-regex.yaml`](crates/telltale-rules/data/tool-call-regex.yaml)).
  See the [rule format](docs/rule-format.md) for this source tree. Use the
  [migration guide](docs/migration-contract.md) when upgrading.
- **Evaluate before execution.** The separate, experimental
  [Hooks command](docs/hooks/README.md) requires harness setup and runs in
  observe mode by default.
- **Desktop app (alpha).** An optional [desktop app](docs/gui.md) runs the
  installed CLI.
- **Embed.** Use [`telltale-core`](crates/telltale/src/lib.rs) for per-action
  findings and session events. The host owns persistence and delivery; see the
  [embedding contract](docs/embedding.md) for the supported interface and
  [how an action links to its transcript record](docs/embedding.md#from-an-action-to-its-record).

Session records reflect what the source reported. They do not independently
verify that a requested action ran or succeeded. See the
[privacy model](docs/privacy-model.md) before forwarding evidence.

### Configuration

The [install guide](docs/install.md) covers source roots, rule overrides,
scheduling, and sinks. Run `telltale config validate` before scanning with
custom content. See the [settings implementation](src/settings.rs) for the
defaults and [bundled examples](config/examples/) for configuration files.

## Project layout

| Start here | Owner |
| --- | --- |
| CLI, state, delivery | [`src/cli/`](src/cli/), [`src/state.rs`](src/state.rs), [`src/sink/`](src/sink/) |
| Where a session comes from | [Discovery](crates/telltale-discover/src/discovery.rs), [source registry](crates/telltale-sources/src/sources/registry.rs), [acquisition](crates/telltale-sources/src/acquisition.rs) |
| How a rule becomes a finding | [Rule language](crates/telltale-rules/src/lib.rs), [tier resolution](crates/telltale/src/rule_resolution.rs), [evaluation](crates/telltale-detect/src/v2/mod.rs) |
| Evidence types, event formats, and privacy | [Schema](crates/telltale-schema/src/lib.rs), [redaction](crates/telltale-schema/src/event/redaction.rs) |
| Where scan, watch and embedding meet | [`process_source`](crates/telltale/src/canonical_runtime.rs), [embedding facade](crates/telltale/src/lib.rs) |
| Pre-execution hooks | [CLI](src/cli/hooks.rs), [runtime](crates/telltale/src/hooks/runtime.rs), [harness adapters](crates/telltale/src/hooks/harnesses/) |
| Integration tests and synthetic fixtures | [`tests/`](tests/) |

The [workspace manifest](Cargo.toml) lists all packages, including the
experimental [inference normalizer](crates/telltale-inference/README.md).
The crates.io package named `telltale` is unrelated; use the Git dependency in
the [embedding guide](docs/embedding.md#getting-the-crate).

## Development verification

Start with a focused test. See the [Makefile](Makefile) for what each gate runs:

```sh
make check-fast   # formatting, Clippy, and focused tests
make check        # broader Rust and workspace checks
make ci-local     # Linux CI checks, including supply chain and packaging
```

For artifact qualification, see [versioning and releases](docs/versioning.md).
For a bug report, include the version or commit and a synthetic reproduction.
Report vulnerabilities through the [security policy](SECURITY.md).

### Test layout

Keep unit tests with their module (`src/a/tests.rs`, or `src/tests.rs` at crate
root) using `#[cfg(test)] mod tests;`. Inline tests may stay if their module
body is at most 40 lines. Split files above about 800 lines by topic under
`tests/` beside the module. Public contract tests belong in the crate's
top-level `tests/`; avoid `#[path]` for unit test wiring.
The [layout gate](tests/test_layout.rs) checks the
[accepted exceptions](tests/test_layout_exceptions.txt); that list may only shrink.
The gate covers `src/` and `crates/*/src/`. The size limit is guidance, not a
gate, for integration tests under `tests/`; `tests/cli/scan_watch/` is split this way.

### Debugging test failures

Start with the failing test and its backtrace. If you need locals or type
information, rerun the same selection with `CARGO_PROFILE_DEV_DEBUG=2` and
`CARGO_PROFILE_TEST_DEBUG=2`. For crashes, keep the binary and symbols from
the reproduction.

## License

[Apache-2.0](LICENSE). See [license and packaging](docs/license-and-packaging.md)
for distributed assets and notices.
