# Install

> **Website:** For an approachable install guide, see [AgentArchaeology.ai/telltale/install](https://agentarchaeology.ai/telltale/install/).

Telltale Core can be installed from a tagged GitHub release archive when one
is available, or built from source with Cargo. In both cases, start with a
fixture-safe scan before pointing the scanner at real agent session stores. See
the [Source Validation Matrix](source-validation-matrix.md) for the canonical
source-support claims and their evidence.

For exact non-production canary identity and output-routing requirements, see
[Controlled development deployment](controlled-deployment.md). Its tested
compatibility record and pinned rollback recipe are historical evidence
against `v0.5.0`, not proof of rollback from the current stable release.
See the [0.9.0 migration guide](migrations/0.9.0.md) before upgrading from
0.8.x, the [0.8.0 migration guide](migrations/0.8.0.md) before upgrading from
0.7.x, and the [0.7.0 migration guide](migrations/0.7.0.md) before upgrading
from 0.6.x.

## Prerequisites

- Rust toolchain with `cargo` when building from source
- Python 3 for strict release metadata validation by the Linux repository installer
- GNU coreutils 9.2 or newer for the Linux repository installer; without it,
  [install the archive by hand](#install-a-linux-archive-by-hand)
- Local access to the agent session stores you want to scan
- Optional: a SIEM or log shipper for the generated JSONL event stream

## Install the CLI with Cargo

The Cargo packages are in current release preparation and are not published to
crates.io yet. After publication, install the CLI with:

```sh
cargo install telltale-cli
```

This installs the sole `telltale` binary. The supported
Rust embedding surface is the separate `telltale-core` package.

## Install From A Release Archive

Tagged GitHub releases publish platform-specific `telltale-*` binary archives
for Linux, macOS, and Windows. Download the canonical archive that matches your
platform, extract the sole `telltale` binary, and use it (`telltale.exe` on
Windows).

### Which Linux archive

Releases after `v0.8.6` have two archives for each of `x86_64` and `aarch64`:

| Archive | Built for | Needs |
| --- | --- | --- |
| `telltale-v<version>-<arch>-unknown-linux-gnu.tar.gz` | Distributions with glibc 2.28 or newer | glibc and `libgcc_s.so.1` (package `libgcc` or `libgcc-s1`, normally installed) |
| `telltale-v<version>-<arch>-unknown-linux-musl.tar.gz` | Alpine | No dynamic libc dependency |

That is the compatibility target. The systems actually tested, all in
containers, are listed under
[Linux archive tests](platform-support.md#linux-archive-tests).

Use the `gnu` archive where it runs. On the repository's synthetic session
fixtures the two `x86_64` binaries reported the same detections. The `musl`
binary can scan more slowly: in local comparisons on 60 MB synthetic sessions it
used about 60% more CPU time on a Claude Code session of many small tool calls,
and about the same on a Codex session of long outputs. `ldd --version` prints
the system's glibc version. On Alpine the `gnu` binary fails with `not found`,
although the file exists.

`v0.8.6` and earlier have only the `gnu` archives. The `v0.8.6` ones need glibc
2.34, and between 2.34 and 2.38 the loader prints a harmless
``weak version `GLIBC_2.39' not found`` line on every run.

`scripts/install-telltale` always installs the `gnu` archive. On Alpine,
download, [verify](#verify-a-release-archive) and extract the `musl` archive
yourself.

### Archive contents and policy

The selected policy for official `x86_64-pc-windows-msvc` release builds is to
statically link the applicable MSVC CRT. These binaries do not require a
separately installed Microsoft Visual C++ Redistributable. The exact
`v0.6.0-rc.3` candidate passed five-platform native verification and clean-Windows
static-CRT and functional acceptance. This policy does not apply retroactively to
`v0.6.0-rc.2` or the immutable `v0.5.0` artifact.

Current release archives and CI smoke checks establish binary packaging and
execution support for Linux, macOS, and Windows. They do not establish broad
live validation of agent source stores on those platforms; source-store support
claims remain bounded by the [Source Validation Matrix](source-validation-matrix.md).

Each archive contains exactly these file members (with `.exe` on Windows):

```text
telltale                    # or telltale.exe
LICENSE
README.md                   # concise release quick start
config/examples/
  telltale-outputs.yaml
  telltale-scan.service
  telltale-scan.timer
  telltale-scan-task.xml
  elastic-telltale-index-template.json
  elastic-telltale-role.json
```

`SHA256SUMS` is published as a separate release asset, not inside the binary
archives. Archives do not include local scanner state, telemetry logs, session
stores, credentials, Splunk/Filebeat content, or other deployment-specific
configuration.

### Selecting an RC candidate

Official stable is `v0.8.6`. Published candidates are immutable; each
candidate's identity and qualification results are on its
[GitHub Release](https://github.com/Dark-Roast-Cyber/telltale/releases). The
[versioning contract](versioning.md) requires RC package/tag equality and separate exact
SHA/checksum identity for candidate artifacts.

The no-argument installer selects the latest stable GitHub Release. For
approved candidate validation, select the exact immutable RC tag:

```sh
RC_TAG='v<version>-rc.N' # replace with one exact published candidate; use only with approval
./scripts/install-telltale --release-tag "$RC_TAG" --no-timer
./scripts/install-telltale --release-tag "$RC_TAG" --from-source --no-timer
```

The explicit path requires that tag's published non-draft prerelease metadata,
derives every archive and checksum URL from that tag, and verifies the archive
manifest, checksum, and binary version before any installer lock, file,
schedule, or systemd-manager mutation. It does not fall back to
`releases/latest`. RC artifacts are immutable; a validation-relevant change
needs the next reviewed RC. GitHub binary releases remain separate from the
later dependency-ordered crates.io publication.

### Verify a release archive

The release workflow publishes a GitHub artifact attestation for every `.tar.gz`
and `.zip` archive. Release assets use `telltale-v<version>-...` names. Once the
RC candidate or a later stable release is published, verify the downloaded
archive as a separate post-publication step before extracting it. For a
published candidate, replace `<version>` with its exact version:

```sh
gh attestation verify telltale-v<version>-x86_64-unknown-linux-gnu.tar.gz \
  --repo Dark-Roast-Cyber/telltale
```

Replace the filename with the archive for your platform. The command checks the
archive's digest and its signed GitHub Actions provenance; an online GitHub CLI
environment is required. The Linux installer verifies the published
`SHA256SUMS` checksum, but it does not perform this GitHub attestation check.

### Quick install (Linux)

A repository installer is available for Linux. It downloads the latest release
binary, verifies it against the release's published `SHA256SUMS`, and installs
it to `~/.local/bin/telltale` (no sudo). A missing or mismatched `SHA256SUMS`
entry stops the install, and `--skip-checksum` is rejected on every install path
before any download. It does not enable anything beyond the binary install unless
you opt in:

```sh
./scripts/install-telltale
./scripts/install-telltale --with-timer
```

The installer needs `mv --no-copy`, which GNU coreutils has since 9.2, so that it
never replaces a file it did not check. It looks for that before any download and
otherwise ends without a change. AlmaLinux 8 and 9, Debian 11 and 12, Ubuntu 20.04
and 22.04, and Amazon Linux 2023 have an older one. `mv --version` prints it. Telltale itself does not need it: use
the [manual way](#install-a-linux-archive-by-hand) there.

The hosted one-line installer is not part of this repository's release cutover;
use the checked-in script above for a reviewed install. It uses one locked,
journaled transaction, verifies `SHA256SUMS`, stages the canonical binary, and
smoke-tests before activation. It performs no product migration or cleanup.
This version cannot migrate older state or Event 1.0/2.0 journals; see
[Managed Service Setup](#managed-service-setup-advanced).
`--from-source` first downloads and validates the selected release's canonical archive provenance, resolves that tag to an
immutable commit, and builds that exact source revision; it does not skip the
prebuilt archive download or bypass release provenance. Add `--with-timer` to
install and enable the canonical user-level systemd timer.

The canonical service runs
`telltale scan --once --emit-activity --summary counts --root "$HOME" --path-profile user`.
systemd writes each scan's stdout summary to the user journal
(`journalctl --user -u telltale-scan.service`). `--summary counts` keeps every
count, status and diagnostic warning but leaves out the per-unit coordinate
lists, which can make a full summary hundreds of kilobytes per run (see
[scan summary forms](telemetry-output.md#scan-summary-forms)). To see the lists
while troubleshooting, run the same command by hand with `--summary full`, or
`--dry-run --summary full` to write nothing. Reinstalling with this installer
replaces a unit generated by an earlier version, which ran without
`--summary counts`.

The installer refuses to run while a drop-in directory exists for the scan
units, such as `~/.config/systemd/user/telltale-scan.service.d/` or
`telltale-scan.timer.d/`, even with `--no-timer`, and names that directory in
its error. Set scan options in a [`settings.d`](#operational-settings) file
instead, then remove the drop-in directory and rerun `systemctl --user
daemon-reload`. For example, `--emit-session-risk-summary
--baseline-deviation-scoring --health-heartbeat-interval-seconds 900` becomes:

```yaml
# ~/.config/telltale/settings.d/50-scan.yaml
version: 1
events:
  emit_session_risk_summary: true
  baseline_deviation_scoring: true
  health_heartbeat_interval_seconds: 900
```

The canonical service already passes `--emit-activity`, which
`baseline_deviation_scoring` needs. Check the result with `telltale config show`.

The user unit declares `PrivateTmp=true`, and the installer checks that
systemd reports `PrivateTmp=yes`. That confirms the declared setting, not
actual isolation: a user-level systemd manager needs an unprivileged user
namespace to give a service its own `/tmp`. On one stock Ubuntu 24.04.5 cloud
guest, the default AppArmor restriction
(`kernel.apparmor_restrict_unprivileged_userns=1`) prevented the namespace setup
needed for isolation. A test user service with the scan service's settings
reported `PrivateTmp=yes`, but its marker was visible in the login session's
`/tmp`. Where the host prevents that namespace setup, treat the scan service's
`/tmp` as shared with your session; this is not a reason to relax that policy.

The installer does not create system users, configure SIEM shippers, or require
root. For managed Linux deployments with the `system` path profile, use the
examples in `config/examples/` and the manual systemd setup below.

Built-in size-based log rotation is enabled by default (100 MB max, keep 5
rotated files). No OS-specific rotation tooling is required for user-profile
installs. See [telemetry-output.md](telemetry-output.md#built-in-rotation) for
configuration details.

The release archive does not include the Linux installer script itself. Active
release assets and units use only the canonical identity; historical migration
files are not runtime aliases.

### Install a Linux archive by hand

Where the installer does not run, this gives the same binary, checked against the
published `SHA256SUMS`. Take the version from the
[releases page](https://github.com/Dark-Roast-Cyber/telltale/releases), and
`aarch64` for a 64-bit ARM system:

```sh
(
  set -e
  version='v<version>'
  archive="telltale-$version-x86_64-unknown-linux-gnu.tar.gz"
  cd "$(mktemp -d)"
  for file in "$archive" SHA256SUMS; do
    curl -fsSLO "https://github.com/Dark-Roast-Cyber/telltale/releases/download/$version/$file"
  done
  grep -F "  $archive" SHA256SUMS | sha256sum -c -
  tar xzf "$archive" telltale
  mkdir -p ~/.local/bin
  install -m 0755 telltale ~/.local/bin/telltale
  ~/.local/bin/telltale --version
)
```

This has no rollback, and it replaces an earlier `telltale` there. For a schedule,
follow the [managed service examples](#managed-service-setup-advanced). To update,
stop a running `telltale watch` or timer first, and repeat these steps.

### macOS

Download the release archive for your architecture and extract the binary:

```sh
# Apple Silicon (aarch64)
curl -fsSLO https://github.com/Dark-Roast-Cyber/telltale/releases/latest/download/telltale-$(curl -fsSL https://api.github.com/repos/Dark-Roast-Cyber/telltale/releases/latest | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/.*"tag_name": *"//;s/"$//')-aarch64-apple-darwin.tar.gz
tar xzf telltale-*-aarch64-apple-darwin.tar.gz
mkdir -p ~/.local/bin
install -m 0755 telltale ~/.local/bin/telltale
```

Or build from source:

```sh
git clone https://github.com/Dark-Roast-Cyber/telltale.git
cd telltale
cargo build --release
mkdir -p ~/.local/bin
install -m 0755 target/release/telltale ~/.local/bin/telltale
```

Verify the archive's checksum or attestation before installing it (see
[Verify a release archive](#verify-a-release-archive)); macOS has no
installer that downloads and verifies a release for you.

The default `user` path profile writes telemetry to
`~/Library/Logs/Telltale/telltale-events.jsonl` and state to
`~/Library/Application Support/Telltale/telltale-state.json`. No sudo is needed
for scans — run as your user.

#### Scheduled scans (LaunchAgent)

`scripts/telltale-launch-agent` schedules an installed binary as a user
LaunchAgent. It runs the same scan as the Linux `telltale-scan.timer`:
`telltale scan --once --emit-activity --summary counts --root "$HOME" --path-profile user`, with
`TELLTALE_LOG_PATH` and `TELLTALE_STATE_PATH` set to the paths above, every 5
minutes and once when the agent loads (at login or install).

```sh
./scripts/telltale-launch-agent install --binary ~/.local/bin/telltale
./scripts/telltale-launch-agent status
./scripts/telltale-launch-agent uninstall
./scripts/telltale-launch-agent plist --binary ~/.local/bin/telltale  # print only
```

`install` checks that the binary reports `telltale <version>` and validates its
bundled rules, writes `~/Library/LaunchAgents/ai.agentarchaeology.telltale.plist`
(mode 0644) and loads it with `launchctl bootstrap gui/$(id -u)`. Without
`--binary` it uses the `telltale` on `PATH`; the plist records the resolved
absolute path. The binary and its directory must be owned by you or root and
not group- or world-writable. Rerunning `install` boots the old job out and
replaces the plist; if the new job does not load, the previous plist is
restored. The script replaces or removes only a plist whose `Label` is
`ai.agentarchaeology.telltale`; any other file at that path is refused.
`uninstall` runs `launchctl bootout` and removes the plist. Both leave
telemetry, state and configuration in place. `status` exits 0 when the job is
loaded and 3 when it is not installed or not loaded.

The job needs a GUI login session for your user: `bootstrap` fails from an SSH
session of a user who is not logged in at the console. Unlike the Linux timer,
there is no optional environment file (`launchd` has none), and the job's
standard output and error are discarded; use `status` for the last exit code.
For the summary's per-unit lists, run the scan by hand with `--summary full`.
`launchd` skips an interval that falls while the Mac sleeps or while the
previous scan is still running; the next interval runs normally, and scans
resume from saved state. The script does not install or update the binary;
rerun `install` after moving it. A plist with the same label written from
earlier versions of this guide is replaced by `install`.

### Windows

Use the reviewed repository scripts from this checkout with Windows PowerShell
5.1 or PowerShell 7 and a current authenticated GitHub CLI (`gh`). Installation
selects the latest official stable Release (`v0.8.6` currently) and verifies the
exact release/tag/commit, GitHub asset digests, `SHA256SUMS`, source/ref/digest-bound
GitHub attestation, canonical nine-member ZIP and executable version before
changing the installation:

```powershell
# If this shell blocks scripts, allow the reviewed scripts for this process only:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\install-telltale.ps1
# Optional, separately selected changes:
.\scripts\install-telltale.ps1 -AddToPath
.\scripts\install-telltale.ps1 -WithScheduledTask
# Or choose environment-resolved discovery when creating the task:
.\scripts\install-telltale.ps1 -WithScheduledTask -ScheduledDiscovery Environment
# Approved published prerelease; no fallback to stable or main:
.\scripts\install-telltale.ps1 -ReleaseTag v0.7.0-rc.4
```

The current-user executable and `install-receipt.json` live under
`%LOCALAPPDATA%\Programs\Telltale`. Runtime defaults remain
`%LOCALAPPDATA%\Telltale\Logs\telltale-events.jsonl` and
`%LOCALAPPDATA%\Telltale\State\telltale-state.json`. No elevation is needed.
Scheduling and PATH changes are disabled by default. Reinstallation retains
installation identity and an existing managed schedule. Open a new terminal
after opting into PATH. The scripts are repository tooling, not additional
release ZIP members; there is no production checksum bypass.

An exclusive current-user lifecycle mutex, file lock, journal, staged executable, digest-bound backup and
journaled executable rename support rollback. A running executable, or a program
holding it open without allowing writes and deletion, blocks replacement and removal
safely: close it and retry. A reader that shares read, write and delete access, such
as a brief scan of a new executable, does not block installation, rollback or
uninstall. Each installed executable receives the permissions inherited at
installation, as on a first install. Reinstallation does not carry permissions or
alternate data streams (such as `Zone.Identifier`) added to the previous executable;
apply custom permissions again after reinstalling. Rerun the installer after interruption;
changed recovery files or task declarations fail closed for operator inspection.

For isolated tests, `-InstallDirectory` and `-DataDirectory` accept separate,
dedicated directories inside the current user's LocalApplicationData folder.
These overrides do not change CLI defaults: use explicit scan paths. Unsafe
aliases (including DOS short paths), PATH separator/expansion characters,
reparse points, hard-linked installed files, unrelated installation
contents and missing ownership receipts are rejected. The boundary trusts the
current user; it does not defend against a malicious process running as that
same user during a transaction.

Or build from source for development-only installation:

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --locked --release --target x86_64-pc-windows-msvc
.\scripts\verify-windows-runtime.ps1 -BinaryPath .\target\x86_64-pc-windows-msvc\release\telltale.exe
.\scripts\install-telltale.ps1 -DevelopmentBinary .\target\x86_64-pc-windows-msvc\release\telltale.exe
```

`-DevelopmentBinary` is a trusted local input, copied and checked for version and
bundled rules. Its receipt says `development-local`; it is never reported as
a verified published artifact. It cannot be combined with `-ReleaseTag`.

For a development build without the manual steps above, run
`.\scripts\build-windows-development.ps1` (add `-Target x86_64-pc-windows-gnu`
only for development-only verification). It builds `telltale` with `--locked`,
checks that `--version` reports the checked-out revision, and prints the binary
path and SHA-256. It never falls back to another target.

To check a live host read-only, run
`.\scripts\verify-live-host.ps1 -BinaryPath <telltale.exe> -Client codex,claude`.
The verifier uses the scanner's default host discovery, including store locations
set through variables such as `CODEX_HOME`. Pass `-Root <source root>` to limit
discovery to an explicit directory. The verifier performs one dry-run scan per
client with temporary log and state paths and reports `passed`,
`passed_with_limits`, `failed`, or `not_available`.

### Windows Scheduled Task example

`-WithScheduledTask` derives `TelltaleScan` from
`config/examples/telltale-scan-task.xml`: current-user SID, interactive logon,
least privilege, every 30 minutes for 365 days after logon, IgnoreNew instances,
and a one-hour execution limit. It binds absolute executable and working-directory
paths and quotes scan-root/state/log arguments. The task runs
`scan --once --emit-activity --summary counts` with those arguments; Task
Scheduler does not keep the summary it prints. Registration starts disabled;
enablement follows committed binary replacement. No service, SYSTEM identity,
password, daemon or MSI is created. Existing tasks must match the exact receipt;
conflicting or modified tasks are retained and block changes.

`-ScheduledDiscovery` selects the discovery scope of a new task. It requires
`-WithScheduledTask`:

| Scope | Task arguments | Discovers |
| --- | --- | --- |
| `Profile` (default) | `--root "<user profile>"` | Default agent-store locations under the user profile. Relocation variables such as `CODEX_HOME`, `CLAUDE_CONFIG_DIR` and `OPENCODE_DB` are ignored, and default project roots are not scanned. |
| `Environment` | `--root .`, as an ordinary `telltale scan --once` | [Environment-resolved discovery](session-sources.md#relocation-variables), using variables visible to the task process. [Project roots](session-sources.md#project-roots) from `TELLTALE_PROJECT_CONFIG`, or the defaults `~/github` and `~/projects`, are searched for project MCP configuration. |

In `Environment` scope, a variable set only in the installing shell is not
passed to the scheduled scan. `CODEX_HOME` replaces the default Codex root,
and `HOME` takes precedence over `USERPROFILE` for home-relative stores.
Fixed user MCP configuration paths such as `.claude.json` are resolved
relative to the task's install directory, so profile-level MCP inventory and
attribution can be absent. Workspace `.mcp.json` under project roots is still
discovered.

Both scopes use the same executable, state and log paths, account, privilege
level and working directory. Opting in authorizes scans of the stores the
selected scope discovers at logon and every 30 minutes. The scope applies only
to this installer-managed `TelltaleScan`; it does not change the CLI default, a
separately deployed task or an embedding host's discovery.

The scope is fixed when the task is created. Omit `-ScheduledDiscovery` on
reinstall to keep the existing scope. A plain reinstall preserves whether the
task is enabled; explicitly passing `-WithScheduledTask` enables it. Passing
`-ScheduledDiscovery` while the managed task exists is refused, even when it
names the current scope. To change scope, run
`.\scripts\uninstall-telltale.ps1` without `-PurgeData`, which keeps logs and
state, then reinstall with `-WithScheduledTask -ScheduledDiscovery <scope>`.
`-WhatIf` reports the requested scope without inspecting an existing task.

Windows CI exercises the installed scan arguments under the task principal and
working directory, using a test dispatcher that supplies a synthetic Codex
store and environment. This does not establish which persistent variables a
task process inherits on a given host.

Executable copying and metadata writes use scratch files outside the installation,
then atomically rename complete files into place. Retry recovers journaled changes.
A killed process may leave a `telltale-install-<GUID>` directory or
`telltale-metadata-<GUID>.tmp` in LocalApplicationData; these scratch leftovers do
not block retry and are retained for separate inspection rather than adopted for purge.

### Windows uninstall and explicit purge

```powershell
.\scripts\uninstall-telltale.ps1 -WhatIf
.\scripts\uninstall-telltale.ps1
# Preview exact generated-data deletions, then confirm:
.\scripts\uninstall-telltale.ps1 -PurgeData -WhatIf
.\scripts\uninstall-telltale.ps1 -PurgeData
# Separate explicit consent for recognized user-authored configuration:
.\scripts\uninstall-telltale.ps1 -PurgeData -PurgeConfiguration -WhatIf
.\scripts\uninstall-telltale.ps1 -PurgeData -PurgeConfiguration
```

Normal uninstall verifies receipts, executable digest and task identity, stops
and removes the managed task, removes managed executable/metadata and undoes only
its own unique user PATH entry (case and trailing slash differences are accepted). It retains logs, state, detection history,
configuration and the data-ownership receipt, so later explicit purge remains
possible. `-WhatIf` performs read-only inspection. Automation may explicitly
supply `-Confirm:$false` after reviewing the plan.

Purge owns only Logs/State directories originally created by the installer and
recognized generated filenames. Existing directories are retained without
adoption. Unexpected files, owners, links or locks block purge; it never
recursively deletes a shared directory. Partial failures return errors and retain
retry metadata where possible. `-PurgeConfiguration` separately selects regular
YAML files under the runtime's user configuration root: `$env:XDG_CONFIG_HOME\telltale`
when set, otherwise `$env:HOME\.config\telltale` when HOME is set, otherwise
`$env:USERPROFILE\.config\telltale`. With none of these set, no user configuration
is selected. Recognized tiers are `rule-packages.d`, `organization-rules.d`, `rules.d`,
`ui-rules.d`, `overrides.d`, `policies.d`, `allowlists.d`, `outputs.d`, and
`settings.d`. Explicit/project configuration roots
remain outside cleanup. Unsafe or relative environment-selected roots fail closed.
All underlying Claude Code, Codex, OpenCode, Gemini and other coding-agent session
stores remain untouched. Downstream embedding consumers' libraries, installation,
and data are outside this standalone lifecycle.

The old `%LOCALAPPDATA%\Telltale\telltale.exe` layout is detected and retained.
Manual executables and tasks have no installer ownership proof. Legacy cleanup
requires separate operator inspection and manual removal of verified artifacts;
these scripts do not adopt it or migrate old state. RC2 remains immutable
published history. Proposed RC3 needs reviewed source preparation and fresh
applicable gates; these scripts do not tag or publish it.

## Build From Source

```sh
git clone https://github.com/Dark-Roast-Cyber/telltale.git
cd telltale
cargo build --release
```

The sole release binary will be available at `target/release/telltale`.

## Verify The Install Safely

Run a fixture-safe dry run before scanning real local session stores:

```sh
cargo run --bin telltale -- scan --once --dry-run --no-local-config --root tests/fixtures/session_stores
cargo run --bin telltale -- config provenance --no-local-config
cargo run --bin telltale -- config validate --no-local-config
cargo run --bin telltale -- rules validate --no-local-config
cargo run --bin telltale -- rules export-default > /tmp/telltale-default-rules.yaml
cargo test
```

The fixture tree under `tests/fixtures/` is synthetic and safe for local
verification.

Use `--dry-run` for this verification step. Do not use `--allow-fixtures`
unless you intentionally want to write synthetic fixture output in CI or local
development.

## Scan Real Session Stores

Once the fixture scan looks healthy, run against your local session stores.
Use the directory that contains the supported session-store roots you want to
scan; for a typical single-user workstation, that is usually your home
directory. Keep `tests/fixtures/` for dry-run verification only:

```sh
cargo run --bin telltale -- scan --once --emit-activity --root "$HOME"
```

For a first real-store check, keep the scan read-only and bounded before
opening it up to every discovered source. `--client` scopes discovery to one or
more supported clients, and `--max-sources` deterministically caps the number of
sources scanned after that filtering:

```sh
cargo run --bin telltale -- scan --once --dry-run --root "$HOME" --client codex --max-sources 5
```

### What a repeated scan reads

`scan --once`, and each scan of `scan --interval-seconds`, leaves out a session file
or store that is as it was when an earlier scan with the same state file read it whole.
The findings are the same as if it had been read: they are in the state already, so
they would not be reported again. The summary counts these sources in
`source_processing.unchanged_source_count`.

A source is read again when any of these holds:

- its path is not valid Unicode;
- it, or a file it can be read with, changed in size, times or identity, was replaced,
  or has more than one hard link. Such files are the `-wal` of a SQLite store, and for a
  Claude Code session that names a stored tool result all stored results of that
  session. One whose records name another session, as after it was resumed, can be read
  with those of every session of its project;
- the `-shm` of a SQLite store was replaced or tells of another commit. Its times do not
  count, as every reader changes them;
- it was written less than 50 milliseconds before the scan, or 2 seconds on a file
  system that only keeps seconds, because a later write could leave the same time;
- the last scan could not read it, read it only in part, or replaced or left out some
  of it;
- the files that the last scan opened were not just the ones it had found there, because
  one was replaced or came at that moment, or this cannot be told. So a SQLite store in
  WAL mode is read once more after a scan that created its `-wal` and `-shm`. On
  Windows a store is always read, which does not have the other sources read again;
- it is a Claude Code session that names a stored tool result which was read only in
  part, or whose folder is behind a link or cannot be read. One that is missing or no
  text has the session read again once that changes, but a missing one each time while
  another stored result has the same name in other case or one that is not ASCII;
- the last read of an OpenCode store reached newer messages. The next scan starts
  there and reads once more. So it does if the next scan could start before
  the last read did, as after the clock was set back or while a message is dated ahead
  of it;
- a sink did not get its events, or durable delivery gave an event up.

Every source is read again after another Telltale version was installed, and when the
rules, settings, policy, allowlist, `--client` selection, output destinations, project
roots or MCP servers are others than before, or anything else changed the state in
between, as another release, `watch`, `--backfill` or `telltale cursor reset` does. So it is each time the
running program cannot read its own file, as after it was replaced. With
`--emit-session-risk-summary`, a source that changed, came or went has the others read
that share a session with it, now or in the last scan. One that
gave something to more than 64 sessions counts as sharing all of them, and so does one of
which this is not known. With `--baseline-deviation-scoring`, all are
read when the baselines changed.

`--dry-run`, `--history` and `--backfill` always read everything. So does
`--fail-on-source-errors`, because it asks whether each source can be read now. To
have an ordinary scan do so, use `--rebuild-baselines`: findings that were reported
stay reported. A change that leaves size, times and identity as they were is only
found this way. So is a stored tool result that was away only while its session was
read, if an administrator had given it a Windows short name without a `~` and the
session names it by that. On Windows that includes a file rewritten in place with its
old size and its modification time set back.

In source builds after `v0.7.5`, `--emit-activity` checks known user MCP
configuration files under `--root`, but does not recursively search that root
for workspace `.mcp.json` files. Workspace MCP discovery uses only the project
roots selected by `--project-config` or `TELLTALE_PROJECT_CONFIG`. With the
default `--root .` and no project configuration, it uses the existing default
project directories (`~/github` and `~/projects`, when present). With an explicit
home root and no project configuration, no workspace directories are walked.
The same scope applies to full scans in `watch` mode.

This keeps a home-root service scan from entering personal Music, Pictures or
Library directories just to find workspace MCP configuration. To include a
workspace, name its project directory in a project configuration file; do not
grant Apple Music or Photos access to work around MCP discovery. Published
`v0.7.5` and earlier archives retain the earlier broad traversal behavior; updating the
source does not change those immutable binaries.

Telltale writes append-only JSONL by default so the output can be reviewed
locally or shipped to a SIEM. The default `user` path profile writes telemetry
under the operating-system-standard per-user location, such as
`$XDG_STATE_HOME/telltale/logs/telltale-events.jsonl` or
`~/.local/state/telltale/logs/telltale-events.jsonl` on Linux,
`~/Library/Logs/Telltale/telltale-events.jsonl` on macOS, and
`%LOCALAPPDATA%\Telltale\Logs\telltale-events.jsonl` on Windows. Use
`--path-profile system` for managed service deployments and
`--path-profile project` when you intentionally want repo-relative development
paths.

Explicit `--log-path` and `--state-path` flags override profile defaults. The
canonical environment overrides are `TELLTALE_LOG_PATH` and
`TELLTALE_STATE_PATH`; precedence is explicit CLI, environment, then profile
default. Unknown inherited variables are ignored.

## Local Rule, Policy, And Allowlist Config

Telltale loads its bundled core rules and the embedded community rule package by
default. Operators can add local YAML and rule packages without repeating every
path by creating a local config root. Existing default
roots are checked in deterministic order:

- `/etc/telltale`; on Windows `%ProgramData%\telltale` (see below)
- `$XDG_CONFIG_HOME/telltale`, or `$HOME/.config/telltale` when
  `XDG_CONFIG_HOME` is not set. On Windows, where `HOME` is usually unset,
  `%USERPROFILE%\.config\telltale` is the final fallback; it is the same
  directory Git Bash resolves through `HOME`.

A relative path in `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME` or
`XDG_RUNTIME_DIR` is ignored, with one line on stderr, as if the variable were not
set.

A deployment tool that changes these files under running hooks should follow
the update order in
[hooks/README.md](hooks/README.md#updating-configuration-in-place).

### Windows system config root

On Windows the system root is `telltale` in the `ProgramData` known folder,
resolved through Windows rather than a literal drive. Unlike `/etc`, any user
can create a folder in `ProgramData`, and a folder created there inherits a
grant that lets `Users` add files. So Telltale reads the system root only when
the root, each of its config folders and each file it reads:

- are owned by Administrators, SYSTEM or TrustedInstaller;
- grant write, append, write-attributes, delete, delete-child,
  change-permissions or take-ownership rights to no one else (inherit-only and
  deny entries are ignored);
- and are not symbolic links or junctions.

Otherwise every command that loads configuration (`scan`, `watch`, `config`,
`hooks`) fails and names the path and the principal, also when the root is
passed with `--config-dir`. Create the root from an elevated prompt, give it
to Administrators, remove every other permission, and grant read access to
users (on a root that already exists, skip the first command):

```powershell
New-Item -ItemType Directory "$env:ProgramData\telltale"
icacls "$env:ProgramData\telltale" /setowner *S-1-5-32-544
icacls "$env:ProgramData\telltale" /reset
icacls "$env:ProgramData\telltale" /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
```

Creating the root this way also stops another user from creating it first,
which would make Telltale refuse to load. Earlier releases read `\etc\telltale`
on the current drive, which any user can create. That folder is no longer read:
while it exists, configuration loading fails until it is moved to
`%ProgramData%\telltale` or removed.

Supported directories for this phase are:

```text
/etc/telltale/
  rule-packages.d/*.yaml|*.yml
  organization-rules.d/*.yaml|*.yml
  rules.d/*.yaml|*.yml
  ui-rules.d/*.yaml|*.yml
  overrides.d/*.yaml|*.yml
  policies.d/*.yaml|*.yml
  allowlists.d/*.yaml|*.yml
  settings.d/*.yaml|*.yml
```

Rule packs resolve in fixed tier order: bundled core rules, rule packages (the
embedded community package and `rule-packages.d`), `organization-rules.d`,
`rules.d` deployment files, and `ui-rules.d` local/UI files. Files are sorted
within each root and roots are processed in configured root order. A higher tier
fully replaces the definition with the same rule `name` in place and must keep
its `id`; unique names are additive. Equal-tier duplicate names, and one `id`
under two names, fail with source diagnostics. Repeated explicit `--rules` paths are
loaded afterward as additive-only documents and cannot replace managed packs.
`overrides.d` files are sorted the same way and applied after packs are merged,
before policy filtering. An entry's `rule_id` names a rule or a chain and sets
its `enabled` or `score`. An entry that names nothing loaded is left out and
the rest still apply: `telltale rules validate` lists it as an
`override_left_out` notice, and `telltale hooks check` prints
`override left out`. An entry that does not parse or sets nothing still fails
the rule build. Override entries set `enabled` and `score` only; to change a
rule's explanation or title, replace the rule (same `name` and `id` in a rules
tier). Exactly one policy file is in effect across all config roots: policies
do not merge. If no explicit `--policy` is provided, more than one discovered
`policies.d` file, in one root or across roots, is a configuration error
(`telltale hooks check` and the hook report it too); `scan`, `watch` and
`telltale rules` can pass `--policy` to name the one to use. A merged policy
would let a later root turn back on what a managed policy turned off without
that showing in any one file, so local tuning on top of a managed policy goes
in `overrides.d`, which layers: every root's files apply in order and a later
root decides a field both set. `scan` and `watch` apply the
same single-file rule for discovered `allowlists.d` files when `--allowlist` is
not provided.

An allowlist entry's `session_ids` accepts a session's raw id or the
`session_id` its events report, so an id copied from an event works. Events
report some ids, such as any that is not all lowercase, as a
`[session:<sha256>]` marker.
An exact marker matches only the session reported under it, never a session
whose raw id is that text. `telltale export --session-id` accepts the same two
forms and reads a log in the reported form: an older row that stored a session's
raw id belongs to the same session as its reported rows, in filters, timelines
and correlation. A log row cannot show whether its stored `session_id` was a
reported marker or a raw id that is literally marker text, so export reads an
exact marker as a reported id.

### What an allowlist entry covers

A session has one detection, which names all the rules that matched in it. An
allowlist suppresses it whole or not at all: nothing is taken out of a detection.

- An entry with `rule_ids` or `categories` covers these rules. The detection is
  suppressed only if each of its rules and chains is covered, by one entry or by
  several together. Otherwise it is reported whole, with its full score, and nothing
  in it shows that an entry matched.
- A chain is covered only by its own ID in `rule_ids`. It has no category, and it does
  not fall with the rules that are its steps.
- Rules of severity `low` or `informational`, such as `execution.shell` for any shell
  command, do not keep a detection that is covered otherwise. `network.download` is the
  exception and has to be covered.
- If an entry has both `rule_ids` and `categories`, one rule has to match both.
- An entry without `rule_ids` and `categories` covers everything in the sessions it
  matches, also what happens in them later.
- `tool_names` is a condition on the session, not on a rule: it is compared with the
  `tool_name` of the detection, which is the first tool call that was read of the
  session. An entry with only `tool_names: [Bash]` therefore hides every finding of
  each session that begins with a Bash call, and none of a session that begins with
  another tool. Add `rule_ids`. `telltale config validate` (`allowlist.notices`) and
  `telltale rules validate` (`notices`) name each such entry that has no `session_ids`
  or `source_path_hashes` either.

In a session that also has a finding that is not covered, a new match of an allowlisted
rule can report that detection again, because it is part of the same detection.

**Trust boundary:** Treat `organization-rules.d`, `rules.d`, and `ui-rules.d` as
trusted operator configuration. Protect them from untrusted or unsigned writes:
higher tiers can fully replace bundled rules, including disabling or changing
detections. Rule-pack integrity or signing is not provided by this configuration
mechanism. `rule-packages.d` files cannot replace or disable core rules, but they
add detections, scores, and analyst-facing text, so install only packages whose
release checksum or attestation you have verified.

### Community rules and rule packages

Detection content comes from three sources that share one rule engine, similar to
running a bundled ruleset beside community and custom rule feeds:

| Source | Delivered as | Default |
| --- | --- | --- |
| Core rules | Compiled into the binary (`telltale rules export-default`) | On; `--no-default-rules` removes them |
| Community rules | Package `telltale.community`, namespace `tdx`, embedded in the binary | On; opt out below |
| Custom packages | Operator-installed `rule-packages.d/*.yaml` files | Off until installed |

Community rules come from the
[Agent Detections repository](https://github.com/Dark-Roast-Cyber/agent-detections),
which reviews each rule against independently labeled synthetic scenarios before
it reaches a release. Use only the core rules with `--no-community-rules` on
`scan`, `watch`, `rules`, and `config` commands, or set
`TELLTALE_COMMUNITY_RULES=0` in a service environment whose arguments are fixed
(`false`, `off`, and `no` also work, in any case).
`--no-default-rules` omits both the core rules and the embedded community
snapshot, while installed packages still load like other managed content.

A rule package is one YAML file in format `telltale-rule-package/v2`: a header
document, then each [Rule v2](rule-format.md) rule or chain as its own `---`
document, sorted by `name`:

```yaml
format: telltale-rule-package/v2
id: acme.agent-rules        # unique package identity
title: Acme agent rules     # display name
version: '1.4.0'
publisher: Acme security engineering
license: Apache-2.0
rule_namespace: acme        # every rule and chain name starts with "acme."
source: https://example.com/acme/agent-rules   # optional, informational
revision: 0123456789abcdef0123456789abcdef01234567  # optional, informational
---
title: Shell profile written
id: 0f8fad5b-d9cb-469f-a165-70867728950e
name: acme.persistence.shell_profile_write
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        tool.written_path|endswith: ['/.bashrc', '/.zshrc']
    condition: selection
level: medium
telltale:
    category: persistence
    score: 30
    explanation: An agent wrote a shell startup file.
```

See [rule packages](rule-format.md#rule-packages) for every header check.
Format `telltale-rule-package/v1`, the only format Telltale 0.7 reads, fails to
load; see the [0.8.0 migration guide](migrations/0.8.0.md).

Packages only add definitions. A package cannot reuse a core rule namespace,
replace a core rule, or replace another package's rule; conflicting package IDs,
namespaces, or rule names fail validation with both sources. Diagnostics never
show paths, so two installed copies of one package are named by version and the
first 12 hex digits of their content SHA-256; `sha256sum` on the
`rule-packages.d` files finds them. Operators may still
tune a package rule through `overrides.d` or replace it from
`organization-rules.d`, `rules.d`, or `ui-rules.d`. Telltale never downloads
packages and rejects packages that contain control or invisible formatting
characters, including a carriage return outside a CRLF line ending.

To run a newer community release without waiting for a Telltale release, verify
and install its package. An installed package with ID `telltale.community`
replaces the embedded snapshot as a whole. This Linux example stages the
published v0.2.1 package and validates it with the installed Telltale binary:

```sh
(
  set -eu
  work="$(mktemp -d)"
  cd "$work"
  repo=Dark-Roast-Cyber/agent-detections
  package=telltale.community-0.2.1.package.yaml
  gh release download v0.2.1 --repo "$repo" --pattern "$package" --pattern SHA256SUMS
  sha256sum --check --strict SHA256SUMS
  gh attestation verify "$package" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/tags/v0.2.1 \
    --source-digest 4460bf576491008726e2415ddfc836b2c1065031
  mkdir -p staged-config/rule-packages.d
  install -m 0644 "$package" staged-config/rule-packages.d/telltale.community.yaml
  telltale config validate --config-dir "$work/staged-config"
  printf 'Staged package and verification files: %s\n' "$work"
)
```

Stop if a verification or validation step fails. The isolated check confirms
the package loads with the binary's defaults. Before replacing a deployed
package, also validate with all the configuration roots the deployment reads,
substituting a staged copy of the root you plan to change. Keep the previous
package outside the loaded roots. Replace the installed YAML by renaming a
temporary file in the same directory whose name does not end in `.yaml` or
`.yml`, then check the effective ID, version and SHA-256. An installed
community package keeps taking precedence after a Telltale upgrade, even if
the new embedded version is newer. Remove the
installed file when you intend to return to the embedded version. See how
[watch picks up config changes](#optional-watch-mode) and how to
[stage changes for Hooks](hooks/README.md#updating-configuration-in-place).

Install a custom package the same way under its own file name. `telltale rules
validate` and `telltale config validate` list each effective package with its ID,
version, content SHA-256, origin (`embedded` or `installed`), and any replaced
embedded version; scans record the same list under
`effective_configuration.rules.packages`.

Use overrides for local rule disablement or score tuning without editing bundled
or custom rule files. `rule_id` is the `name` of a rule or a chain. A rule's
`score` is 0 to 100, as in a rule file, and a higher one is refused; a chain's may
be higher:

<!-- rule-example: skip -->
```yaml
version: 1
description: Local workstation tuning.
overrides:
  - rule_id: network.download
    enabled: false
    reason: Too noisy on this workstation.
  - rule_id: secret.env.read
    score: 20
    reason: Lab environment tuning.
```

Use `--config-dir <path>` to use explicit config roots instead of the default
roots, and `--no-local-config` when a command should ignore local config.
Explicit config roots must exist so path typos fail closed.
Missing default roots and missing config subdirectories are optional. Present
roots and subdirectories must be directories; metadata or enumeration failures
are errors, not a reason to fall back to defaults. Discovered `.yaml`/`.yml`
entries must resolve to regular files. Valid symlinks are followed, but dangling
configuration symlinks and wrong-type YAML entries fail discovery before scan
outputs or state are activated. Metadata diagnostics report a bounded error
classification without configuration paths or contents. `rules` commands do
not discover `outputs.d`, and only `rules validate` looks into `allowlists.d`, for its
notices; `--no-local-config` bypasses discovery.

Use `telltale config validate` as the local config preflight before running scans with
custom content. It resolves config the same way as `scan` and `watch`, validates
the effective rule, override, and policy set, validates the selected allowlist
YAML, compiles the rules and the tokenization setting, and prints a JSON status
summary without reading session stores.

Use `telltale rules export-default` when you want to inspect or fork the bundled
default rules from an installed binary. Save an edited copy in the intended
managed tier (`organization-rules.d`, `rules.d`, or `ui-rules.d`) when it should
replace rules with matching names; keep each replaced rule's `id`. Passing an exported copy with `--rules` is additive-only;
use `--no-default-rules` if it is intended to be the complete explicit rule set.
Do not edit bundled defaults in place.

### Operational settings

`settings.d` files hold the operational choices that otherwise need `TELLTALE_*`
variables or flags, so one deployed file gives every workstation, VM, and
container the same behavior. Each file needs `version: 1`; every other key is
optional, and the values shown are the defaults:

```yaml
version: 1
rules:
  community: true                    # TELLTALE_COMMUNITY_RULES, --no-community-rules
detections:
  process_chain: true                # TELLTALE_PROCESS_CHAIN_DETECTIONS
  related_session_scoring: false     # TELLTALE_RELATED_SESSION_SCORING
risk_thresholds:                     # TELLTALE_RISK_THRESHOLD_LOW, _MEDIUM, _HIGH, _CRITICAL
  low: 20
  medium: 50
  high: 70
  critical: 90
operational_alerts:
  max_scanner_errors: 3              # TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS
  max_scan_duration_ms: 300000       # TELLTALE_OP_ALERT_MAX_SCAN_DURATION_MS
log_rotation:
  max_size_bytes: 104857600          # TELLTALE_LOG_ROTATE_MAX_SIZE, --log-rotate-max-size; 0 disables
  keep: 5                            # TELLTALE_LOG_ROTATE_KEEP, --log-rotate-keep
install_inventory:
  enabled: true                      # --install-inventory-disabled
  interval_seconds: 86400            # TELLTALE_INSTALL_INVENTORY_INTERVAL_SECONDS, --install-inventory-interval-seconds
events:
  emit_activity: false               # --emit-activity
  emit_session_risk_summary: false   # --emit-session-risk-summary
  baseline_deviation_scoring: false  # --baseline-deviation-scoring; needs emit_activity
  health_heartbeat_interval_seconds: 0 # TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS, --health-heartbeat-interval-seconds; 0 is off
watch:
  debounce_ms: 500                   # watch --debounce-ms
  min_scan_interval_ms: 10000        # watch --min-scan-interval-ms
scan:                                # scan and watch
  experimental_clients: []           # --experimental-client; see Experimental clients below; a later file replaces the whole list
  # max_source_bytes: <bytes>        # 1 to 1073741824; unset adds no limit; see Source admission below
diagnostics:                         # opt-in scan records; see docs/telemetry-output.md
  scan_phases: false                 # TELLTALE_DIAGNOSTICS_SCAN_PHASES, scan --diagnostics scan-phases
  process_resources: false           # TELLTALE_DIAGNOSTICS_PROCESS_RESOURCES, scan --diagnostics process-resources
  # path: <path>                     # TELLTALE_DIAGNOSTICS_PATH, scan --diagnostics-path; default diagnostics/ beside the state file
tokenization:                        # experimental; scan and watch; see Pre-detection tokenization below
  enabled: false
  fields: [message, tool_arguments, tool_result] # a later file replaces the whole list
  credential_api_key: true
  patterns: []                       # [{id, pattern, rules}]; a later file replaces the whole list
  on_incomplete: withhold            # withhold or pass_raw
hooks:                               # telltale hooks; see docs/hooks/README.md
  mode: observe                      # detect-only; enforce returns ask and deny to the harness
  on_error: allow                    # allow, ask or deny when evaluation fails
  on_unevaluable: ask                # allow, ask or deny for a call that cannot be read
  reason_detail: full                # full or minimal reason text for the harness
  ask: human                         # human: the harness's approval prompt; model: a deny that tells the model to ask the user
  # state_dir: <path>                # TELLTALE_HOOKS_STATE_DIR; default under XDG_STATE_HOME or LOCALAPPDATA
  # telemetry_path: <path>           # TELLTALE_HOOKS_TELEMETRY; default telemetry.jsonl in the state dir
  telemetry:                         # rotation of the hooks records file
    max_size_bytes: 104857600        # 0 disables
    keep: 5                          # archives kept; 0 keeps only the active file
  self_protection_rules: true
  # harness_protection: monitor      # with mode: enforce, which findings about a harness's own files, directory and launch are returned: monitor (none), standard (those that deny), strict (all); default monitor, or strict under tamper_prevention, where a lower level is invalid
  tamper_prevention:
    enabled: false                   # true locks the self-protection rules against overrides and policies
  test_signatures:
    enabled: false                   # true loads the harmless enforcement test rules (tth.test.*)
  grants:
    enabled: false                   # true: a stopped call can be allowed by the user's grant line (`telltale allow`); needs self_protection_rules
    covers: ask_and_deny             # ask_and_deny, or ask: a grant then never covers a deny
  thresholds:
    action_ask: 50
    action_deny: 90
    time_windows:                    # [] turns them off; a later file replaces the whole list
      - {seconds: 60, ask: 100, deny: 200}
      - {seconds: 300, ask: 150, deny: 300}
    command_windows:                 # [] turns them off; a later file replaces the whole list
      - {commands: 5, ask: 100, deny: 200}
      - {commands: 20, ask: 200, deny: 400}
    # session_ask: <score>           # lifetime session score; off when unset; a later file cannot unset it
    # session_deny: <score>
    repeated_denials: 3
  window:
    max_records: 256
    max_bytes: 2097152
    max_result_bytes: 16384
  evaluator:
    enabled: true                    # TELLTALE_HOOKS_EVALUATOR
    autostart: true
    idle_timeout_secs: 1800
    request_timeout_ms: 10000
    # socket: <path>                 # default evaluator.sock in the state dir
```

Precedence, lowest to highest: defaults, settings files (roots in order, files
sorted within a root, so a later file wins per key), environment variables, then
explicit flags. The `events` on/off flags and `scan --diagnostics` can only
turn their setting on;
`--health-heartbeat-interval-seconds 0` turns the heartbeat off. A
vendor-managed `10-vendor.yaml` and a local `90-local.yaml` can share one
directory. Unknown keys, an unsupported `version`, files over 64 KiB,
and environment values that do not parse fail the command before it scans or
writes anything; an empty variable counts as unset. Integer variables are
unsigned decimal numbers with no surrounding whitespace, so a padded value such
as `" 5 "` fails; a leading `+` is accepted, as in YAML. Booleans ignore
surrounding whitespace and accept `0`/`1`, `false`/`true`, `off`/`on`, and
`no`/`yes` in any case. Unrecognized variable names, including misspelled
`TELLTALE_*` names, are ignored, so confirm a value's origin with
`telltale config show`. `--no-local-config` skips every settings file but still
applies `TELLTALE_*` variables and flags.

Risk thresholds must not decrease: `low <= medium <= high <= critical`. Equal
values are allowed and leave a band empty. Telltale checks the merged values
after files, variables and flags apply, because each source can be valid on
its own and still invert the result: for example, `TELLTALE_RISK_THRESHOLD_HIGH=10`
with the default `medium: 50`. An inverted set fails every command that reads
settings before it writes anything. The error names the first inverted pair
with each value's origin.

Path variables, such as `TELLTALE_LOG_PATH`, `TELLTALE_STATE_PATH`,
`TELLTALE_PROJECT_CONFIG`, `CODEX_HOME` and `OPENCODE_DB`, are used literally.
`~` is never expanded, so let your shell or service manager expand it. Only
`path:` entries inside a project config file expand a leading `~/`.
Session-store variables apply only to the default `--root .`; see
[session sources](session-sources.md#host-root-rules).

`telltale config show` prints each setting's effective value, default, origin
(`default`, `settings_file`, `environment`, or `cli`), and `source` without
reading session stores. `source` is the winning file's path hash, the variable,
or the flag, and `files` lists each file read with its path hash. Each scan
records the same view under `effective_configuration.settings`. Settings are
read when a command starts, so restart `watch` or a service to apply a change;
`export --correlate` reads the default roots. Log/state paths and project roots
keep the precedence described above. Telltale libraries do not read these
variables; an embedding host passes values through the [Rust API](embedding.md).

`settings.d` is trusted like `rules.d` and `allowlists.d` in the same root:
anything that can write the user config root, including a coding agent running
as that user, can change these settings. A managed deployment that must not
honor user files runs with `--config-dir /etc/telltale` (root-owned) and sets
variables and flags in its service unit. Scan summaries record each setting's
origin and source, so a SIEM can alert when a value comes from an unexpected
file or variable.

#### Pre-detection tokenization (experimental)

Experimental and off by default; names and behavior may change. With
`tokenization.enabled: true`, `scan` and `watch` replace recognized
sensitive values in the selected `fields` with a placeholder before
detection runs, and output shows each one as `[redacted-secret]`.
`credential_api_key` recognizes the credential shapes the bundled
`credential.api_key.pattern` rule matches. Each `patterns` entry adds an
operator class: a dotted `id`, a regular expression, and optional `rules`,
the ids of enabled rules that should also match that class's placeholder.
Any other rule that needed the replaced bytes no longer sees them, and a
bound rule's exclusion cannot match inside a replaced value, so a match the
exclusion suppresses by default can be reported. A value
shorter than its placeholder cannot be replaced: `on_incomplete: withhold`
then withholds that field family of the observation from detection, which
reports visibility-limited coverage; `pass_raw` evaluates it with the short
value left as text.

- Session records and contextual investigation still read the raw session
  text through the output sanitizer.
- `telltale hooks` does not use this setting.
- Evidence hashes and action identities differ for fields that held a
  replaced value, and the semantic provenance identity changes whenever the
  setting is on.
- Errors and `telltale config show` name patterns by `id` and position, never
  by their text. An unknown or disabled rule in `rules` fails the scan
  before it reads any session.

**Tokenization can expose secrets that default mode redacts.** It can also
emit evidence text that default mode withholds entirely. Leave it off if
you rely on default redaction. The output sanitizer sees placeholders in
place of the matched text, which can change what it recognizes:

- A credential can absorb all or part of an assignment key or flag, leaving
  the value visible. Examples include `<token>password: <value>`,
  `<token>--password <value>` and keys split at punctuation or an escape
  (`pass-word`, `pass.word`, `pass\u0077ord`).
- A `Bearer` value that runs into `//user:password@host` can leave the URL
  password visible. Text immediately after a fixed-length credential such
  as an AWS access key ID can also remain visible where default mode masks
  the whole word.
- A credential immediately before a private key block can absorb the start
  of its header, exposing the key body and preventing `secret.private_key.read`
  from matching. Replacing a credential **inside** the key body can also
  suppress that rule's action match on a tool result.

A pattern is applied to each text value separately, never to a key together
with its value. One value often appears in several texts: a structured
value, the flattened search text of a result, a command line, a path. A
pattern that depends on surrounding text would replace the value in some of
them and leave it readable in others. Write a pattern that recognizes the
value by its own characters (word boundaries such as `\b` are fine). Patterns
with a text or line anchor (`^`, `$`, `\A`, `\z`) are rejected for that
reason. Recognition work per text is bounded: a text that patterns would
search over and over (overlapping classes, a `value` group much shorter
than its match) stops being recognized and counts as incomplete. The bound
does not cover a pattern whose alternatives make the regex engine read past
the match it reports (`a+b|a`), so prefer patterns without such
alternatives.

The [privacy model](privacy-model.md) still describes what output contains.

#### Source admission

Set `scan.max_source_bytes` in `settings.d` to defer large JSONL session
files. Unset, the default, defers none, and reads at most the first 512 MiB of a
file. `scan` and `watch` check each file's
size just before acquiring it. A deferred file still counts as discovered,
but adds no detections or baseline data and does not advance ingestion
progress. Once the file fits, `scan --once` or `watch --initial-scan` can read
it. A file change that brings it within the limit also lets `watch` read it
on the next triggered scan. Restarting `watch` with a higher limit does not
by itself trigger a scan of an unchanged file.

Use the stdout [scan summary](telemetry-output.md#scan-diagnostics) to
monitor `source_processing.admission.deferred_source_count`. A deferral
reports `source_admission_deferred` and `partial` coverage there. It does
not produce a deferral event or trigger `--fail-on-source-errors`. A source
that stays over the limit stays out of detection.

The range is 1 to 1073741824 bytes (1 GiB); remove the key from the settings
files to remove the limit. A file within a limit you set is read whole, so
1073741824 reads sessions of up to 1 GiB, which takes more memory. Session files
over 128 MiB are scanned after all others and take minutes: about 2 to 15 minutes
of CPU and up to 2 GiB of memory for 512 MiB of synthetic sessions, and about 30
minutes for the slowest known, which was made to be slow
([large files](embedding.md#large-files)); 134217728 leaves them out. The limit
covers every session source that is a JSONL file: Claude, Codex (archived and
headless sessions too), Copilot session events, OpenClaw JSONL, Qwen and Pi.
SQLite stores keep their existing handling. This is a file-size check, not a
memory ceiling: the file may grow after the check, and [memory use](embedding.md#source-size)
depends on its content. A file whose size cannot be observed follows normal
acquisition and error reporting.

#### Experimental clients

Support for some clients is experimental: it may miss activity and can change in
any release. Telltale does not look for, watch or read their session stores until
you opt in, for one command or in `settings.d`:

```bash
telltale scan --once --dry-run --experimental-client claude_cowork
```

```yaml
version: 1
scan:
  experimental_clients: [claude_cowork]
```

An opted-in client is read together with the supported ones. `--client` still
limits a scan to the clients it names, and refuses an experimental client that is
not opted in. The flag can be repeated and replaces the list in `settings.d`; no
variable sets it. An unknown name is an error that lists the known ones.
`investigate transcript` reads no settings, so it needs the flag. `status` and
`export` read what was already written and need no opt-in. Install inventory does
not list experimental clients. With an explicit `--root` that holds fixture-layout
data beside a real store, an opted-in client's store included, the fixture data is not
read and the summary warns `fixture_layout_not_read`.

| Client | Reads |
| --- | --- |
| `claude_cowork` | [Claude Cowork](session-sources.md#claude-cowork-experimental) sessions of the Claude desktop app that run on the computer, on macOS and Windows. Sessions in the cloud are not seen; on Pro, Max and Ultra plans these are all new ones. No transcript that Cowork wrote has been read yet; Windows is untested. |
| `cursor` | [Cursor](session-sources.md#cursor-experimental) agent transcripts of the desktop app and the `cursor-agent` CLI, and with them Cursor's MCP configuration. They hold no results, times or call IDs. Tested with synthetic stores only. |
| `antigravity` | [Google Antigravity](session-sources.md#google-antigravity-experimental) transcripts of the CLI and the desktop app, and with them Antigravity's MCP configuration. Results have no call ID. Read from transcripts of CLI 1.5.26 and 1.5.30 on Linux and one conversation of the app. |

## Project Roots

Project roots scope project-level MCP configuration inventory; no session
store is read from them. A full scan reports an older Copilot process log found
there as a [retired format](session-sources.md#retired-formats) without
opening it. By default, Telltale uses `~/github` and
`~/projects` if they exist. To customize, declare project roots in a YAML
config file:

```yaml
projects:
  - name: my-project
    path: ~/github/my-project
```

Pass the config to scans or watch mode:

```sh
cargo run --bin telltale -- scan --once --root "$HOME" --project-config projects.yaml
```

You can also set `TELLTALE_PROJECT_CONFIG` to a platform-native path list
instead of repeating the flag. On Windows that is not a colon-separated string.
When neither is provided, Telltale uses the
default paths (`~/github` and `~/projects`).

## Optional Watch Mode

Use `telltale watch` when you want repeated scans after local session-store changes.
The watch command accepts the same repeated `--client <id>` filters as
`telltale scan`, which keeps filesystem watches and triggered scans scoped to the
selected supported clients:

```sh
cargo run --bin telltale -- watch --initial-scan --client codex --client opencode --root "$HOME"
```

Keep scanner state, JSONL, and the durable outbox outside watched session-store
roots, including watched project roots. Other directories under `--root` are
valid. [Watch startup](../src/cli/scan/watch.rs) checks this before monitoring.

Watch starts idle: by default it scans a source only after that source changes. With
new scanner state, in which no scan has recorded any session yet, the first change has
every existing session scanned, and their findings reported, also without
`--initial-scan`.
With the opt-in [liveness heartbeat](telemetry-output.md#liveness-heartbeat), a
due heartbeat triggers a full scan, even without changes, or widens a pending
change-triggered scan to a full scan. Add `--initial-scan` to run one full scan
of every existing session after the filesystem watches are registered. A write
during that scan is still queued and scanned afterward. `--iterations` counts
change-triggered and heartbeat-triggered scans and must be at least 1. The
initial scan is always uncounted, even when it also handles a due heartbeat;
`--initial-scan --iterations 1` still waits for one later triggered scan.
Heartbeat scans use normal persistence; with `--dry-run`, neither events nor
scanner state are persisted.

Watch reads one session file over 128 MiB in a scan, after all other sources, and
what else changed is scanned before the next. After each it reads no large file for
four times as long as that one took, also none that is new, and then goes on without
a further change. Files it has not read yet, which include renamed ones, and known
ones that changed take turns, and of each the one that waits longest is next.
However many there are and however steadily they grow, watch uses about a fifth of
one core for them.

While watch reads a large file it scans nothing else. A small session that changes
in that time is reported after it: mostly after seconds to minutes, and for the
slowest file of 512 MiB known, which was made to be slow, after about 30 minutes.
That is no upper limit. A stop signal is also seen only once the file is read. If
that delay matters more than large files, set
[`scan.max_source_bytes`](#source-admission) to 134217728 for watch and scan them
with a scheduled `telltale scan --once`.

What is written to the only large session is reported after up to about six scan
times, because a line written just after a scan began waits for the next one.
Measured with four synthetic sessions of 140 MiB that grew all the time: watch used
19% of one core, and small sessions were reported 0.1 to 1.7 seconds after they
were written.

Of a file over the most that is read (512 MiB by default), what is written past
that is not scanned, so watch does not read the file again for it. It reports once
that the file has grown past the limit. Such a file counts as unchanged while the
last part that is read stays the same, so a change made in place before that part
goes unseen.

A scan that failed, or in which reading the file broke off, is tried again without
a change, after at least a minute. The wait doubles each time in a row, up to 32
times its first length. Once the file has changed, the usual wait applies, so a
file that cannot be read does not delay what is written to it. A scan that left out
damaged records or reached an [evaluation limit](embedding.md#large-files) is not
repeated until the file or the rules change, as in a smaller file.

A smaller session file or store that could not be read, for example because another
program kept an OpenCode store locked for longer than the 5 seconds a scan waits, is
also tried again without a change: after a minute, then after twice as long each time
in a row, up to 32 minutes. Scans for other changes in between do not put this off.
Its error is reported once while it stays as it is. One whose content cannot be read
is not tried again until it changes.

Every other scan of watch follows the same wait. One that looks for new sessions,
or that reads every session, leaves out a large file that is not due. It counts it
in `source_processing.waiting_large_source_count` if it changed or was not read
completely, and otherwise in `source_processing.unchanged_source_count`. After a
change of rules or of the allowlist, large files are evaluated again as well, each
once its wait is over. A tool result that Claude Code saves in a project counts as
a change of every large session of that project. The first time a file waits, watch
says so on stderr. `telltale scan` never waits.

Once later changes will be seen, watch prints one line to stderr that starts
with `telltale watch: ready`. It reports the number of watched roots and
whether the initial scan ran, and it never includes paths. Each scan still
prints its summary on stdout.

A program that starts watch can pass `--exit-on-stdin-close` and hold watch's
standard input open. Watch then stops as on Ctrl+C when that input closes, which
also happens if the program crashes. Do not use it in a service, where standard
input is usually closed from the start.

A scan for a change reads the session files and stores that are new or changed,
and no others, however many old ones there are. Every session is read, one over
128 MiB only if it is new to this watch or changed since it was last read, or if
the rules or the allowlist did:

- by `--initial-scan` and by a due heartbeat;
- with the first change while the scanner state records no session yet, as on a new
  installation or after the state was deleted. Run `telltale scan --once` before, if
  you want those findings at a time you choose;
- when it is not known what changed: notifications were lost, or a watched root
  was gone for a while. Watch says so on stderr;
- after a scan that found other rules or another allowlist than before. An edit
  alone starts no scan; the next change does;
- once durable delivery gave an event up, was deleted or replaced, and a detection
  had been held back meanwhile. That detection is then
  [sent after all](telemetry-output.md#event-families).

Sessions written while watch was not running are therefore read only once they
change again, or by one of these scans. Until 0.8.6 the next new session file
made watch read all of them. **If watch runs as a service, or is restarted, use
`--initial-scan`** to read what it missed; scanner state keeps findings already
reported from being reported again. For a deleted session file nothing is
scanned; the inventory change is reported with a later scan.

Watch tells a changed file by its size, times and identity. For a SQLite store it
also compares the write-ahead log, for Claude Code the stored tool results beside
the session. A file with more than one hard link, and any that cannot be
examined, is read with every scan for a new session. A change that leaves size,
times and identity as they were is read only by a scan of every session, as in
the list above. A heartbeat makes such scans regular.

What spans more than one session file is worked out from the files a scan reads.
With `--emit-session-risk-summary`, the summary of a session kept in several
files covers those read. A changed MCP configuration, with `--emit-activity`, and
a changed baseline, with `--baseline-deviation-scoring`, apply to an old session
when that is next read.

Another Telltale process, such as a scheduled `scan --once`, can hold the
scanner state, the event log or the durable outbox. Watch then keeps the
changes, says so once on stderr, and tries again after 1 second, later up to
every 10 seconds. Delivery of what is already in the outbox goes on where it
can. `telltale status` does not show the wait; watch says on stderr when it is
over and how long it lasted. Watch repeats the message every 10 minutes while
this lasts, and ends with exit status 1 after one hour without a success in which
the scanner state was not saved either. A scan saves it after each session file
over 128 MiB, so one of several such files may take longer than an hour; watch
reports what changed in that time once it is done. A
service manager can start it again; the changes that waited are then read with
`--initial-scan`. This also applies to the initial scan, so the ready line can
come late. Any other failure to use the state, the log or the outbox ends watch
at once. So does a delivery whose outcome cannot be recorded, because waiting
would send it again.

Watch reads settings, environment variables and the set of discovered config
files once, when it starts. Restart it to apply an edit to `settings.d`; a new
process picks up the change. Rule and allowlist files that were already
discovered are reread on each scan.

### Session files kept open on macOS and Windows

macOS reports new content of a file when the program that wrote it closes the
file, which for a session file can be at the end of the session. Windows can wait
as long. On both, watch therefore also compares the size, modification time and
identity of the JSONL session files it knows, about once per second:

- the 64 that changed last, every time;
- up to 256 others, in turn. An old session that is taken up again is noticed
  after about one second for every 256 session files there are, and is then one of
  the 64. It takes longer while a scan runs or where the file system is slow.

A difference starts a scan like any other change, after `--debounce-ms` and
`--min-scan-interval-ms`. A session over 128 MiB also waits its turn, as
described above. Files that did not change are not read. Directories are not
listed for this: a new session file is still found by its notification. The
numbers are fixed. A session found through a link is compared where the link led
when watch found it; a link that is put into that path later is not followed.

## Check Scanner Status

After a scan writes JSONL telemetry, use `telltale status` to review the latest local
scanner summary:

```sh
cargo run --bin telltale -- status
```

The command keeps its top-level `status` field for the status lookup result. The
latest scanner health check is reported separately as `health_component`,
`health_check_name`, and `health_check_status`, matching the health event fields
that SIEM dashboards can group by as `component`, `check_name`, and `status`.
Neither field is a monitoring verdict. Journal-backed lookup requires a strictly
readable Event3 journal containing native health, whose status is always `ok`.
Event 1.0/2.0 records make that journal unreadable even when it also contains
Event3 health. With an independently readable durable outbox, queue health can
still be reported while the journal is unavailable (see
[durable queue health](telemetry-output.md#durable-queue-health)).

Use `attention_required` and `attention_reasons` instead. Reasons are closed
codes: `scanner_errors` when the latest health event counted scanner errors,
plus one code for each kind of operational alert recorded after it
(`source_parse_outage`, `unsupported_harness_format`,
`scanner_error_threshold_exceeded`,
`scan_duration_threshold_exceeded`, `sink_delivery_failure`, or
`operational_alert` for any other type). `source_backlog_unfinished` comes from
the scanner state instead: a session store still has older messages to read, so
its newer activity is not evaluated yet. It clears when a scan with that state
finishes the backlog, and is reported without a readable journal too.
`source_position_ahead_of_clock` comes from it too: a stored cursor is ahead of
the clock, so what is written until then is not evaluated.
With `--outbox-path`, the outbox adds
`delivery_blocked`, `delivery_given_up`, `delivery_pending` and `delivery_resting` (see
[durable queue health](telemetry-output.md#durable-queue-health)).
`telltale cursor list` shows which stored cursor is
draining; if its store no longer exists, reset that cursor.
`scan_root_taken_for_fixtures` means that your home holds what looks like Telltale's
test data and no session store of a harness, so a scan with `--root` of your home is
refused; `fixture_layout` names the file or folder and the next step. See [fixture
behavior](session-sources.md#fixture-behavior).

`telltale status` also loads the configuration that the next scan would, and shows it
under `configuration`: `status` is `ok`, with the number of active rules and the
[notices](policy-modes.md#names-that-nothing-has), or `invalid`, with the `error` that
stops every scan. The attention reasons are `no_active_rules` and
`configuration_invalid`. If scans use `--config-dir` or `--no-local-config`, give
`status` the same. `state_saved_time` is when the scanner state was last saved, which a
scan does when it ends and a scan that fails does not, so an old time means that scans
do not run or fail. `telltale cursor reset` saves the state too, so after a reset the
time is that of the reset until the next scan ends. The check does not know a file
named by `--rules`, `--policy` or `--allowlist`, nor the environment of a service. It
refuses the outputs that a scan refuses, but does not read their credentials, so a
missing one shows only when a scan runs.

The health count, and with it `scanner_errors` and the `max_scanner_errors`
alert, leaves out `canonical_values_bounded` scanner errors. A tool argument or
result over its size bound (routine for heredocs and large file writes) is
replaced while the rest of its call is still evaluated. That `scanner_error`
event is still written, and the scan summary still counts and lists the unit,
but it does not by itself require attention. Quarantined units, parse failures
and other scanner errors still count. A health event written by 0.7.x counted
such calls as quarantined units, so its attention stays reported until the next
health event.

With a successfully inspected durable outbox (`--outbox-path`), an unavailable
journal produces queue-health JSON with `status: unavailable`, and
`attention_required` is `true` if the outbox or the scanner state gives a reason and
`null` otherwise. Without that usable outbox, an unavailable journal
produces a nonzero exit and no status JSON. Event 1.0/2.0 records make a journal
unreadable; current status does not report `historical_only`.

When native health is available, `attention_required` is `null` if no alert was
recorded and the latest health event's `scanner_error_count` cannot be read as a
number, or the outbox named with `--outbox-path` cannot be read. Any positive count counts as scanner errors, including counts above the
64-bit range.

These fields describe the scan that wrote the latest health event
(`last_scan_time`). One that reads session files over 128 MiB can write several, each
after the events of the last; all alerts and detections of the scan count.
Scans write health for a newly emitted scanner error, an
alert, or a source inventory change. Every full `--backfill` scan writes health
regardless of those triggers. An ordinary full scan also writes an opt-in
heartbeat when the configured
`events.health_heartbeat_interval_seconds` has elapsed since the recorded
enabled-mode health event, no marker timestamp can be parsed from otherwise
readable state, or the selected timestamp lies in the future (the
[liveness heartbeat](telemetry-output.md#liveness-heartbeat)). Health events
written while the heartbeat is off do not create or update the marker.
A `watch` scan of single changed sources does not report inventory changes. One
that looked for new sources does, once watch has read every existing session
since it started; before that, only the first scan of an installation does.
Targeted scans do not add a heartbeat, `--history` never adds one, and
`--dry-run` persists neither events nor state.
A heartbeat is an ordinary health event: alerts recorded before it no longer
count toward `attention_reasons`, while its `scanner_error_count` is current.
A standing scanner-error count alerts when an ordinary full scan first crosses the
threshold, not on every later full scan above it. `--history`, `--dry-run`, and
`--backfill` do not retain that suppression; full scans in those modes alert
whenever the count is above the threshold. Targeted scans do not evaluate this
inventory-wide threshold. A suppressed repeat does not by itself write another
health event. After you repair a source, attention can therefore stay reported
until a later health event.
For a current pass or fail result, run
`telltale scan --once --fail-on-source-errors`. The scan first completes as
usual and writes only what it would have written anyway. `--dry-run` writes
nothing, and `--history` writes events but never reads or writes scan state.
It then exits with status 3 if any source failed: a parse error, a source with
[damaged records](telemetry-output.md#scan-diagnostics), degraded
discovery such as a missing `--root`, a failed project config, a
[file over 128 MiB](embedding.md#large-files) that was not read to its end,
activity and MCP usage events that could not be built
(`source_activity_omitted`, the detections are kept), or calls and messages not
evaluated because the source exceeded its evaluation capacity (quarantined as
`evaluation_capacity_exceeded`). That holds for every scan that finds such
calls or records, also when no new event is written because the source was
already reported. Other quarantined units and replaced over-bound values are
coverage limits, not failures, and do not change the exit status.
Without the flag, exit 0 means only that the scan completed.

## Managed Service Setup (Advanced)

The checked-in systemd templates use the canonical `telltale-scan` unit names
and `TELLTALE_*` environment. Published v0.7.0 and v0.7.1 retain explicit state and
historical-event migration for operator-selected paths. This version does not.
See the [migration contract](migration-contract.md). There is no in-place
upgrade path for another product.

The repository and release archives include Linux-oriented systemd examples in
`config/examples/telltale-scan.service` and `config/examples/telltale-scan.timer` for
managed deployments that use the `system` path profile with a dedicated service
account. This is an advanced path for shared scan servers or fleet-managed
hosts where the scanned session stores are explicitly made readable by the scan
account.

The canonical service uses `/usr/local/bin/telltale`,
`/var/log/telltale/telltale-events.jsonl`, and
`/var/lib/telltale/telltale-state.json`.
Create the service account and directories with permissions that let Telltale
append telemetry while granting your shipper read-only access to the log file.
Use `config/examples/telltale-logrotate` as a starter Linux rotation policy so
the active shipper target remains `/var/log/telltale/telltale-events.jsonl`.
The user installer does not create these managed system paths; configure them
only as part of an explicitly managed system deployment.

For the common workstation case, the quick installer above sets up a user-level
timer that runs as your user with no sudo and no service account.

## Optional SIEM Setup

Telltale writes append-only JSONL. Review the generated event schema and your
environment's data-handling requirements before forwarding events to a SIEM or
central log platform. See [telemetry-output.md](telemetry-output.md) for the
vendor-neutral event-output model and forwarding boundary.

Configure file monitors for the active path profile. Workstation installs write
to the `user` profile path by default, such as
`~/.local/state/telltale/logs/telltale-events.jsonl` on Linux. Managed Splunk/Filebeat
deployments should run scans with `--path-profile system` or explicit
`TELLTALE_LOG_PATH`/`TELLTALE_STATE_PATH` values and monitor
`/var/log/telltale/telltale-events.jsonl`. The current project profile uses
`logs/telltale-events.jsonl` unless an explicit path selects otherwise.
