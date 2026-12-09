# Controlled development deployment

Status: operator procedure for validating an exact development build with a
stable package version. The development-archive installer rejects RC package
versions, so a release candidate is installed only from its published
prerelease ([Selecting an RC candidate](install.md#selecting-an-rc-candidate)).
This procedure does not make a build a release or authorize deployment to a
live host.

## Current deployment guidance

Use the [installation guide](install.md) for published releases; qualification
requirements and results are recorded with each
[GitHub Release](https://github.com/Dark-Roast-Cyber/telltale/releases). Use
this procedure only for an exact unreleased development candidate in a lab or
on an explicitly approved canary target; it does not replace the normal release
process.

The compatibility record and rollback recipe below come from a historical lab
against `v0.5.0`. They do not establish rollback compatibility with the current
stable release. For upgrading a user install to 0.8 and rolling it back, see
[Upgrade and rollback](migrations/0.8.0.md#upgrade-and-rollback). A new canary needs its own approved baseline, backup inventory,
and validated upgrade/rollback evidence.

## Identity

An official release is identified by its immutable Git tag, GitHub Release,
archive attestation, published `SHA256SUMS`, and extracted binary checksum. A
development canary is identified by both:

```text
full clean Git commit SHA
SHA-256 of the exact candidate archive and extracted binary
```

The embedded short Git hash from `telltale --version`, package verification,
producer manifest, and rules fingerprint are corroborating evidence. They do
not replace the full SHA and checksums. For a given package line,
version output alone cannot distinguish an untagged build from an official
release artifact. See the [versioning contract](versioning.md#current-series).

Use `telltale-dev-<40-character-sha>-<target>.tar.gz` for the archive name.
Never give a development archive an official `telltale-v<version>-*` release
name, attach it to an existing GitHub Release, or call it stable.

## Historical Issue #37 compatibility record

Historical evidence from comparing official `v0.5.0` with a later development
candidate; not a claim that every later build was exercised. The lessons that
still apply to any canary:

| Surface | Rollback effect |
| --- | --- |
| Binary identity | The same reported version is ambiguous. Retain or recover the release archive and checksum. |
| Event schema | Event 3.0 is byte-identical across both, so JSONL may stay in place; snapshot it with the state set. `event_id` permits downstream deduplication but does not make HEC or UF exactly-once. |
| Rules | Bundled rule content advances; detection output may differ. Do not copy development bundled rules over release rules. |
| Configuration | Newer keys (such as `delivery:`) are rejected by the older release and must be restored or removed on rollback. |
| Scanner state | State schema 1.0 round-tripped release → development → release with a synthetic fixture. Backup is still mandatory. |
| Durable outbox | The older release does not read it. Quarantine it rather than merging. |
| Protected assignment store | Removed. The new build leaves a store directory from an older build with the `protected-assignment` feature untouched. Keep it if rollback to a build that used it is possible: that build needs its ledger and keys to replay assigned identities. |
| Environment file, service and timer | Compatible. Preserve exact prior bytes and enabled/active state, and restore them exactly. |
| Installer and package | Development-archive validation runs before any lock, unit, schedule or binary mutation; failed smoke restores the prior binary and units. A development archive is local evidence, not a Release asset. |

Because configuration is not downgrade-compatible even though scanner state is,
rollback restores configuration and state together.

## Output routing

Local durable Event3 JSONL remains enabled in every supported topology. Select
exactly one canonical remote ingestion path for that JSONL:

| Route | Direct HEC sink | Universal Forwarder monitor for canonical JSONL |
| --- | --- | --- |
| UF-primary (repository operational default) | Disabled | Enabled |
| HEC-primary | Enabled | Disabled |

`config/examples/telltale-outputs.yaml` ships direct HEC disabled. The
deployment-managed UF-primary stanza must monitor
`monitor:///var/log/telltale/telltale-events.jsonl` for the system profile (or
the exact selected user-profile path). No UF configuration is part of the
release archive. Enabling direct HEC without removing that UF monitor sends the
same canonical events twice. It is allowed only when duplicate ingestion is an
explicit, separately named test.

HEC uses rustls certificate verification and public roots by default. `ca_file`
replaces the default roots with the configured corporate certificates.
`insecure_skip_verify: true` is an explicit lab-only exception that emits a
warning; do not enable it to make a canary pass. Use an environment or private
file token reference. Record only whether endpoint, TLS, token, HTTP 2xx, and
indexed count were observed, never the token or endpoint credentials.

## Build and package an exact candidate

Use a clean detached worktree for the selected SHA. These commands mirror the
Unix release bundle rather than creating a second package format.

```sh
candidate='<full-40-character-sha>'
target="$(rustc -vV | awk '/^host:/ {print $2}')"
canary_root="${XDG_DATA_HOME:-$HOME/.local/share}/telltale-canary"
install -d -m 0700 "$canary_root"
worktree="$canary_root/worktree-$candidate"
artifact_dir="$canary_root/artifacts-$candidate"

git fetch origin main
git cat-file -e "$candidate^{commit}"
git worktree add --detach "$worktree" "$candidate"
test -z "$(git -C "$worktree" status --short)"
test "$(git -C "$worktree" rev-parse HEAD)" = "$candidate"
cargo build --manifest-path "$worktree/Cargo.toml" --locked --release --target "$target"

mkdir -m 0700 -p "$artifact_dir/bundle/config/examples"
install -m 0755 "$worktree/target/$target/release/telltale" "$artifact_dir/bundle/telltale"
install -m 0644 "$worktree/LICENSE" "$artifact_dir/bundle/LICENSE"
install -m 0644 "$worktree/release/README.md" "$artifact_dir/bundle/README.md"
printf '\nDevelopment-Source-SHA: %s\n' "$candidate" >>"$artifact_dir/bundle/README.md"
for file in telltale-outputs.yaml telltale-scan.service telltale-scan.timer \
  telltale-scan-task.xml elastic-telltale-index-template.json elastic-telltale-role.json; do
  install -m 0644 "$worktree/config/examples/$file" "$artifact_dir/bundle/config/examples/$file"
done
archive="$artifact_dir/telltale-dev-$candidate-$target.tar.gz"
tar czf "$archive" -C "$artifact_dir/bundle" \
  telltale LICENSE README.md config/examples/telltale-outputs.yaml \
  config/examples/telltale-scan.service config/examples/telltale-scan.timer \
  config/examples/telltale-scan-task.xml \
  config/examples/elastic-telltale-index-template.json \
  config/examples/elastic-telltale-role.json
archive_sha256="$(sha256sum "$archive" | awk '{print $1}')"
binary_sha256="$(sha256sum "$artifact_dir/bundle/telltale" | awk '{print $1}')"
"$artifact_dir/bundle/telltale" --version
printf 'source_sha=%s\narchive_sha256=%s\nbinary_sha256=%s\ntarget=%s\n' \
  "$candidate" "$archive_sha256" "$binary_sha256" "$target"
```

Before replacement, run the repository gates in [Validation](#validation).
Keep `rustc -vV`, package verification, and clean-tree output with the checksum
record.

## Back up and quiesce

For durable delivery, the copies below preserve evidence for reconciliation.
They are not a resumable outbox and journal set. Read the
[durable rollback boundary](telemetry-output.md#delivery-guarantees) before
upgrading.

Set paths for the approved target; do not infer them. This example is for the
current-user installer. Managed system installations need equivalent approved
paths and are not handled by this installer. First inspect the effective unit,
`telltale.env`, explicit config roots, `/etc/telltale`, output documents, and
CLI arguments. If any of `TELLTALE_STATE_PATH`, `TELLTALE_LOG_PATH`, JSONL
`path`, or durable `outbox_path` points outside the roots below, add that exact
path and its coordination sidecars to a target-specific source-to-backup
inventory. The inventory MUST cover every effective configuration root
(including `/etc/telltale` when present), environment file, scanner state,
canonical JSONL and rotations/lock, durable outbox and sidecars, unit files and
their drop-in directories, and Hooks state. Hooks state defaults to `hooks/`
under the state root below; add the exact directory when `hooks.state_dir`,
`hooks.telemetry_path`, `TELLTALE_HOOKS_STATE_DIR` or a hook command's
`--state-dir` moves it.
For each path, record its absolute source, backup destination, checksum (for an
existing file), and whether it was absent. A path recorded absent must be
removed during rollback if the canary created it. Stop before quiescing if any
effective path is unknown, outside the inventory, or cannot be copied and
verified.

```sh
set -euo pipefail
state_root="${XDG_STATE_HOME:-$HOME/.local/state}/telltale"
config_root="${XDG_CONFIG_HOME:-$HOME/.config}/telltale"
unit_root="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
backup_root="${XDG_DATA_HOME:-$HOME/.local/share}/telltale-backups"
backup="$backup_root/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$backup_root" "$backup"

for unit in telltale-scan.service telltale-scan.timer; do
  systemctl --user is-enabled "$unit" >"$backup/$unit.enabled" || printf 'disabled\n' >"$backup/$unit.enabled"
  systemctl --user is-active "$unit" >"$backup/$unit.active" || printf 'inactive\n' >"$backup/$unit.active"
  systemctl --user disable "$unit" || test "$(systemctl --user is-enabled "$unit")" = disabled
  systemctl --user stop "$unit" || test "$(systemctl --user is-active "$unit")" = inactive
done
test "$(systemctl --user is-active telltale-scan.service)" = inactive
test "$(systemctl --user is-active telltale-scan.timer)" = inactive
cp -a "$HOME/.local/bin/telltale" "$backup/telltale"
sha256sum "$backup/telltale" >"$backup/telltale.sha256"
paths=(
  "$state_root"
  "$config_root"
  /etc/telltale
  "$unit_root/telltale-scan.service"
  "$unit_root/telltale-scan.timer"
  "$unit_root/telltale-scan.service.d"
  "$unit_root/telltale-scan.timer.d"
)
# Append every effective external JSONL, outbox, state, config root, and sidecar
# found during inspection. The reviewed target inventory must not omit one.
: >"$backup/path-inventory.tsv"
for source in "${paths[@]}"; do
  test "${source#/}" != "$source" && test "$source" != / && test "${source#*$'\n'}" = "$source"
  destination="$backup/paths/${source#/}"
  if test -e "$source" || test -L "$source"; then
    install -d -m 0700 "$(dirname "$destination")"
    cp -a -- "$source" "$destination"
    printf 'present\t%s\t%s\n' "$source" "$destination" >>"$backup/path-inventory.tsv"
  else
    printf 'absent\t%s\t%s\n' "$source" "$destination" >>"$backup/path-inventory.tsv"
  fi
done
find "$backup" -type f ! -name backup.manifest -print0 | sort -z | \
  xargs -0 sha256sum >"$backup/backup.manifest"
sha256sum -c "$backup/backup.manifest"
```

Confirm the retained binary checksum against the baseline's verified archive
record. A backup failure stops the canary.

## Install and canary

All five development identity arguments are mandatory and cannot be combined with
release-tag, from-source, or checksum-bypass modes.

```sh
package_version='0.6.0' # stable-package development example; obtain from exact build metadata
./scripts/install-telltale \
  --development-archive "$archive" \
  --development-sha "$candidate" \
  --development-sha256 "$archive_sha256" \
  --development-binary-sha256 "$binary_sha256" \
  --development-version "$package_version" \
  --no-timer
test "$(sha256sum "$HOME/.local/bin/telltale" | awk '{print $1}')" = "$binary_sha256"
```

The installer verifies archive safety and exact members, archive checksum,
the full source SHA bound in the bundled README, extracted binary checksum,
reported package version plus embedded candidate SHA, bundled rules, synthetic
fixture scan, generated unit policy, and disabled schedules before replacement.
It atomically stages replacement and restores the previous binary and units if
its post-replacement smoke fails.

Run one approved synthetic source through the actual service configuration.
Validate every emitted line with the existing Event3 gate/consumer. Record:

- exact binary checksum and version output;
- scan exit success and expected synthetic result;
- Event3 schema SHA
  `9014a15c010bc613b4deb7e0195ec56f702e9e950fb13a12c6937a733e38d754`;
- local JSONL append and state health;
- selected remote route only;
- for HEC, endpoint configured/TLS enabled/token configured/HTTP status/indexed
  event count, without values or credentials;
- `systemctl --user start` and `status` for the service;
- `systemctl --user enable --now` and `list-timers` for the timer only after the
  one-shot service canary passes.

An HTTP success proves request acceptance, not indexing. If indexing cannot be
checked without exposing sensitive data, record it as unverified. Confirm that
the unselected remote path is disabled before claiming no duplicate ingestion.

## Historical Issue #37 rollback recipe

This recipe restored the historical `v0.5.0` baseline. It is not a
current-release rollback instruction or evidence that later state or
configuration is downgrade-safe. For 0.8, use
[Upgrade and rollback](migrations/0.8.0.md#upgrade-and-rollback).

1. Disable and stop the timer; stop the service.
2. Quarantine the complete post-canary state/config directory for diagnosis.
3. Run `./scripts/install-telltale --release-tag v0.5.0 --no-timer` to recover
   and verify that exact official release. If the network is unavailable, use the separately
   verified retained official archive through an approved offline process; do
   not substitute an unverified copied binary.
4. Restore the pre-canary state and configuration directories atomically while
   all schedules remain stopped. Apply every source-to-backup inventory row:
   restore and checksum existing paths, and remove canary-created paths recorded
   absent. This is mandatory if development-only durable configuration/outbox
   was used. Validate every source is the same reviewed absolute non-root path
   before removing or replacing it; never apply an edited or untrusted inventory.
5. Restore prior unit bytes if they differed, run `systemd-analyze verify`, and
   `systemctl --user daemon-reload`.
6. Confirm the restored binary SHA-256 equals the pre-canary/published value.
7. Run the same synthetic one-shot canary and validate Event3.
8. Restore each service/timer enabled and active state from its record only
   after the scan passes. A normally configured one-shot service is disabled
   and inactive; treat a different prior state as an explicit local policy.

Do not merge a development outbox into v0.5.0 state. Event3 JSONL is compatible,
but keep the quarantined canary log as separate evidence until rollback health
is proven.

## Failure handling

| Failure | Deterministic action |
| --- | --- |
| Source, package, checksum, version/SHA, schema, provenance, or evaluation gate | Stop before installation. Nothing is replaced. |
| Installer policy or candidate preflight | Stop. Installer leaves the canonical binary unchanged. |
| Replacement or installer smoke | Installer attempts binary/unit rollback and retains its journal/staging if rollback cannot be proven. Do not start services; inspect the journal. |
| Service or scan | Disable schedules, quarantine post-canary state, and perform full rollback. |
| HEC | Keep local durable JSONL; do not enable UF as an ad hoc second path. Roll back or fix only under the approved scope. |
| Timer | Keep it disabled; validate service directly, then roll back if timer health remains failed. |
| Rollback binary replacement | Keep schedules disabled. Do not run either binary until exact identity is restored. |
| State restore | Keep schedules disabled and preserve both state sets. Escalate; do not combine them. |

## Validation

Before selecting a candidate, run:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
make local-event-feed-check
make event3-contract-check
make producer-provenance-check
./scripts/package-verify
make release-public-docs-check
make CARGO_LOCKED=--locked release-fixture-smoke
```

Also run canonical evaluation and require the counts recorded in
[tests/evaluation](../tests/evaluation/README.md) to hold unchanged. Verify repository and generated units with
`systemd-analyze verify` where available.

## Release recommendation

A successful development canary is evidence for release preparation, not
production authorization. Production should use an official stable release
that has passed its own applicable qualification and publication gates. A
different candidate needs separate qualification; historical lab or platform
evidence does not authorize deployment. Check the candidate's release record
for its gates and results, and obtain explicit operator authorization
before any live deployment.
