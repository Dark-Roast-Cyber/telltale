# Security and release operations

These commands are the repository-owned security and release surfaces. Run
them from the repository root. They do not publish, tag, or mutate GitHub.

## Local security checks

Release-line metadata is governed by the single
[version-consistency gate](../versioning.md#authoritative-version-gate).
Run `make version-consistency-check` after version/lock changes; release preflight
and tag workflows use that same implementation. Package verification is readiness
evidence, not authorization for a GitHub Release or separate crates.io publication.

Install the exact tool versions declared by the Makefile, with Cargo's locked
tool dependency resolution, then run the common gate:

```sh
make security-tools
make security-check
```

`security-check` verifies the installed versions, runs `cargo audit -D warnings`,
runs `cargo deny check all`, runs the focused SBOM generator/validator tests,
and checks every external action in all public workflows. The audit
command fetches the RustSec advisory
database by default; do not use `--no-fetch` or `--stale` for release evidence.
An unavailable or stale advisory database is a blocked check, not a pass.

The current exact tool ownership is:

| Tool | Version | Owned by |
| --- | --- | --- |
| Rust toolchain | `1.99.1` | `rust-toolchain.toml`, CI/release workflow `toolchain` input and Makefile version check |
| `cargo-audit` | `0.22.2` | `Makefile` `CARGO_AUDIT_VERSION` |
| `cargo-deny` | `0.20.2` | `Makefile` `CARGO_DENY_VERSION` |
| `cargo-semver-checks` | `0.52.0` | `Makefile` `CARGO_SEMVER_CHECKS_VERSION` (`make semver-tools`, checked by `make semver-check`) |
| SBOM generator | repository `scripts/generate-sbom.py`, format revision `1` | repository |

The baseline lockfile exposed two live RustSec findings during implementation:
`RUSTSEC-2026-0190` was resolved by upgrading `anyhow` to `1.0.103`, and
`RUSTSEC-2026-0204` was resolved by upgrading `crossbeam-epoch` to `0.9.20`.
Neither advisory is ignored in `deny.toml` or the audit command.

`RUSTSEC-2024-0449` reports the archived `unsafe-libyaml` dependency as
unmaintained. The workspace replaces deprecated `serde_yaml` with the YAML
Organization's maintained `yaml_serde` and `libyaml-rs`. Cargo's package rename
preserves existing `serde_yaml` imports; no advisory exception is added. The
parser still uses unsafe Rust internally, so this is a maintenance correction,
not a claim of memory safety. Rule-loader regression tests preserve offline
anchor/alias support and rejection of malformed and ambiguous documents.
There is no rules HTTP editor.

`deny.toml` is derived from the live locked graph. Sources, wildcard
requirements, and advisories fail closed. The allow list contains only SPDX
identifiers observed in the graph. Unusual license expressions use
package/version-specific exceptions. Duplicate-version skips identify exact
locked members and their graph reason; they do not skip advisory, license, or
source checks. When Cargo.lock changes, rerun both tools, review every new
diagnostic, and update only the narrowest documented exception or dependency.
Never add a blanket advisory ignore.

The optional [desktop app](../gui.md) has its own lock file and
`apps/telltale-gui/deny.toml`, checked by `make gui-security` in CI's security
job. That policy allows one Git source, the Rune UI framework, and requires a
pinned commit. The root policy still allows none, and the release workflow does
not build or check the app.

## Pins and automated updates

Workflow actions use full 40-character commit SHAs. The trailing comment is
the resolved release tag for human review. To review a pin update, resolve the
tag to its commit (for example with `git ls-remote --tags`), update the SHA and
comment together, then run:

```sh
make workflow-pins-check
```

The Linux release binaries are built inside PyPA `manylinux_2_28` and
`musllinux_1_2` images. `scripts/build-linux-release` names each image by
`sha256` digest and the same check rejects a tag. Dependabot does not update
these: take the digest of a newer dated tag from `quay.io/pypa`, change all
four together, and let the `Linux release build` CI job build with them. The
build has no network access and sees the checkout and the crate cache
read-only.

The release preflight installs the Event 3.0 validator from
`scripts/event-validator-requirements.txt`, which pins each package by version and
`sha256`. Dependabot does not update it; its header says how to renew it. A test
rejects any workflow job that has `id-token: write` and runs `pip install`,
`cargo install` or the like, also through a Make target or a script.

Dependabot proposes weekly updates for GitHub Actions and Cargo dependencies.
Review action diffs, tool-version changes, lockfile changes, advisory output,
and the complete security/release gates before accepting an update. A tool
version change must update the exact version in the Makefile and the CI/release
install evidence together; installation remains `cargo install --version
<exact> --locked`.

## SBOM generation and verification

The release SBOM has the fixed local and asset name
`telltale-sbom.cdx.json`. It is generated from `cargo metadata --locked`,
starting at every released workspace package and following normal/build edges.
It contains the locked crates.io or workspace package content needed by the
released workspace, not developer-only test dependencies, and omits timestamps
and host paths.

```sh
make release-sbom
python3 scripts/generate-sbom.py --check target/release/telltale-sbom.cdx.json
```

The generator invokes locked Cargo metadata twice and compares the exact JSON
bytes. It also validates the emitted deterministic CycloneDX 1.6 subset,
including license-choice shape, graph references, component hashes, required
properties, and serial format. This is not full official CycloneDX schema
validation. The release preflight generates and uploads that file but cannot sign:
it runs tools and packages from registries. A separate job, `attest-sbom`, runs
none, compares the uploaded file with the tagged checkout and lockfile, and
attests it. After downloading the artifacts, the release job runs
`scripts/generate-sbom.py --check release-downloads/telltale-sbom.cdx.json`
against the tagged checkout and lockfile before generating `SHA256SUMS`. It
then requires the fixed asset, validates its CycloneDX shape through
`release-artifact-manifest`, and publishes it beside the seven archives. Archive
attestations remain in place, and the SBOM has its own attestation subject.

## Release integrity verification

The tagged release path is ordered as: security gates and SBOM generation in
preflight; the SBOM attestation, which publication waits for; existing format, Clippy, tests, package, public-boundary, and
fixture gates; native archive builds, a check that each Linux binary needs at
most glibc 2.28 or is static musl, and archive attestations; exact artifact
set validation; SBOM/checksum/manifest validation; then the existing immutable
Release reservation and publication. Publication cannot bypass a failed
preflight or build job.

After downloading a release, verify the complete checksum asset and the
attestations before running a binary:

```sh
sha256sum -c SHA256SUMS
gh attestation verify telltale-<tag>-x86_64-unknown-linux-gnu.tar.gz \
  --repo Dark-Roast-Cyber/telltale
gh attestation verify telltale-sbom.cdx.json \
  --repo Dark-Roast-Cyber/telltale
```

Use `make release-artifact-manifest` for local downloaded archive review. The
release workflow additionally sets `REQUIRE_SBOM=1` so a missing or substituted
SBOM fails closed.

## Windows release qualification

Release artifacts link the MSVC CRT statically. These checks pin and verify the
supply chain but do not qualify a Windows runtime; each candidate still needs
native verification and clean-host qualification.
