# Platform support

What works on Linux, macOS and Windows on `main` (the 0.9 line), and how each
item is verified. The owning documents linked in each row hold the contract;
this page only summarizes them. Published 0.7.x releases differ where noted.

## How to read the cells

Each cell gives the support status (**supported**, **partial**, or **not
supported**) and its evidence:

- **CI:** tests run in a named GitHub Actions lane of
  [ci.yml](../.github/workflows/ci.yml). The Linux lanes are `Test`
  and `Test feature slices` (ubuntu-latest, `make ci-linux-test`). The macOS lane is
  `macOS (aarch64-apple-darwin)`. The Windows lanes are `Windows tests`,
  `Windows feature slices`, `Windows Hooks corpus` and `Windows release and lifecycle`, all on
  `x86_64-pc-windows-msvc`. The Windows lanes do not run on draft
  or documentation-only pull requests. The macOS lane runs for pushes to `main`
  and manual runs, not pull requests. CI uses synthetic fixtures on hosted
  runners and is not real-host validation.
- **Host:** validated on a real host, with the version and date the linked
  record gives.
- **Documented only:** the behavior is described, but no test or host run is
  recorded.
- **Not verified:** no tracked record establishes it.

## Features

| Feature | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Scan and [watch](install.md#optional-watch-mode) | Supported. CI: `Test`. Host: published v0.9.0-rc.1 `x86_64` archives, scan and watch with made-up sessions, 2026-12-28 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8141888855)) | Supported. CI: macOS lane, including a release-build fixture scan. Host: published v0.7.3 `aarch64` archive ran fixture scans, native watch, heartbeat and log rotation on macOS 27.2.1, 2026-11-20 ([record](release-verification-v0.7.3.md#independent-local-macos-evidence)); source build of `main`, scan and watch with made-up sessions on macOS 27.2.1, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)) | Supported. CI: `Windows tests`. Host: published v0.7.3 ZIP passed the native verifier (bundled rules, positive fixture, Event 3.0, provenance) on Windows 11 Pro; the record gives no date ([record](release-verification-v0.7.3.md#independent-local-windows-evidence)). Source build of `main`, scan and watch with made-up sessions on Windows 11, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)) |
| Scheduled scanning | Supported: user systemd timer from `scripts/install-telltale --with-timer`; system timer from the [managed service examples](install.md#managed-service-setup-advanced). CI: `Test` (installer tests are Linux-only). Host: the timer of an installed v0.9.0-rc.1 ran at its interval in a Fedora container with systemd, 2026-12-28 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8141888855)) | Supported: [user LaunchAgent](install.md#scheduled-scans-launchagent) from `scripts/telltale-launch-agent`; needs a GUI login session. CI: macOS lane, against the real `gui/<uid>` launchd domain. Host: source build of `main` ran at its interval, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)); start at login not verified | Supported: [Scheduled Task](install.md#windows-scheduled-task-example) from `install-telltale.ps1 -WithScheduledTask`, every 30 minutes. CI: `Windows release and lifecycle`. Host: a separately registered task with this interval ran twice by itself, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)); the installer's own option and start at logon not verified |
| [Session sources and default paths](session-sources.md#host-discovery-candidates) | Supported for all ten source identities (fixture-backed). CI: `Test`. Host: bounded live validation of the OpenCode default store ([record](source-validation-matrix.md#live-validation-status), no date) | Supported (fixture-backed); OpenCode also checks `~/Library/Application Support`. CI: macOS lane. Host: live stores not verified; the v0.7.3 macOS run used synthetic fixtures only | Partial: paths resolve through `USERPROFILE` and `LOCALAPPDATA` ([host root rules](session-sources.md#host-root-rules)). CI: `Windows tests`. Host: bounded live runs for `codex.sessions` and `claude.projects` (2026-10-14), a `pi.sessions` dry run (2026-11-18), and OpenCode Desktop v2.0.24 discovery (2026-10-05; full-store acquisition failed). Other sources: not verified |
| [Relocation variables](session-sources.md#relocation-variables) | Supported. CI: `Test`. Host: not verified | Supported. CI: macOS lane. Host: not verified | Supported; `TELLTALE_PROJECT_CONFIG` takes a Windows path list. CI: `Windows tests`. Host: not verified |
| [Session records](embedding.md#session-records) and [full transcripts](embedding.md#full-transcripts) | Supported. CI: `Test`, including the `opencode-sqlite` slice. Host: not verified | Supported; a root reached through a linked directory such as `/var` is accepted. CI: macOS lane, including the `opencode-sqlite` slice. Host: not verified | Supported. CI: `Windows tests`, including the `opencode-sqlite` slice. Host: not verified |
| [Sinks](telemetry-output.md#delivery-guarantees): JSONL, Splunk HEC, Elastic | Supported. CI: `Test`. Host: not verified | Supported. CI: macOS lane. Host: v0.7.3 JSONL emission and rotation passed; JSONL and Elastic bulk export failed schema checks for credential rules, fixed in v0.7.4 ([record](release-verification-v0.7.3.md#remaining-export-issue)) | Supported. CI: `Windows tests`. Host: not verified. No parent-directory flush: JSONL relies on flushed handles and write-through renames |
| [Durable outbox and private storage](telemetry-output.md#durable-storage-boundaries) | Supported: parent `0700`, database `0600`. CI: `Test`. Host: not verified | Supported, as Linux. CI: macOS lane. Host: not verified | Partial: enabled on `main` with an access control list granting the user, `SYSTEM` and `Administrators`. Published 0.7.x refuses durable delivery on Windows. CI: `Windows tests`, synthetic unit and CLI tests only. Host: not verified |
| [Hooks](hooks/README.md), per harness | See [Hooks by harness](#hooks-by-harness) | See [Hooks by harness](#hooks-by-harness) | See [Hooks by harness](#hooks-by-harness) |
| [Long-lived Hooks evaluator](hooks/architecture.md#platforms) | Supported: Unix socket, autostarted. CI: `Test`. Host: Codex CLI 0.166.0 deny served by the autostarted evaluator, 2026-11-04 ([report](hooks/e2e/2026-11-04-codex-cli-0.166.0.md)) | Supported: Unix socket. CI: macOS lane. Host: not verified | Supported: named pipe, autostarted, open only to the same user at no lower integrity. CI: `Windows tests` (real-pipe unit tests and binary tests, including Low-integrity and restricted-token evaluators that hooks refuse). Host: not verified |
| [Hooks state protection](security/hooks-threat-model.md) | Supported: state, journal and telemetry directories `0700`; runtime files opened as regular files only. CI: `Test`. Host: not verified | Supported, as Linux. CI: macOS lane. Host: not verified | Partial: directories get an access control list granting the user, `SYSTEM` and `Administrators`; reparse points are not followed. CI: `Windows tests` against real access control lists in an elevated session; non-elevated paths are untested. Host: not verified |
| System config root | Supported: `/etc/telltale`. Documented only | Supported: `/etc/telltale`. Documented only | Supported on `main`: [`%ProgramData%\telltale`](install.md#windows-system-config-root), read only when owned and writable only by Administrators, SYSTEM or TrustedInstaller. CI: tested against real access control lists in the Windows lanes. Host: not verified |
| [MCP inventory](mcp-tool-inventory.md) | Supported: fixed paths under the scan root. CI: `Test`. Host: not verified | Supported, as Linux. CI: macOS lane. Host: not verified | Reads the same root-relative paths. CI: `Windows tests`. Whether harnesses keep their MCP config there on Windows: not verified |
| Install and uninstall | Partial: [`scripts/install-telltale`](install.md#quick-install-linux) installs a checksum-verified user binary; needs GNU coreutils 9.2 or newer, else [by hand](install.md#install-a-linux-archive-by-hand); no uninstall script. CI: `Test` and `Package verification (POSIX sh)`. Host: installed v0.8.6, v0.9.0-rc.1 over it, and v0.8.6 again in a Fedora container, 2026-12-28 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8141888855)) | Partial: [manual archive or source install](install.md#macos); no installer or uninstaller; `telltale-launch-agent uninstall` removes only the schedule. CI: macOS lane (LaunchAgent). Host: source install and removal, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)) | Supported: [`install-telltale.ps1`](install.md#windows) and [`uninstall-telltale.ps1`](install.md#windows-uninstall-and-explicit-purge) with rollback and explicit purge. CI: `Windows release and lifecycle` regression matrix. Host: install, uninstall and purge, 2026-12-26 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)) |
| Release artifacts | Supported: `x86_64` and `aarch64` `linux-gnu` archives, for glibc 2.28 or newer after v0.8.6 (v0.8.6 needs 2.34). After v0.8.6 also static `linux-musl` archives for Alpine; see [which Linux archive](install.md#which-linux-archive). CI: `Linux release build` builds all four and runs a fixture scan on glibc 2.28 or Alpine; native release verification of v0.7.3 passed on both `linux-gnu` archives ([record](release-verification-v0.7.3.md#github-actions-evidence)). Containers: [Linux archive tests](#linux-archive-tests). Host: published v0.9.0-rc.1 `x86_64` archives, 2026-12-28 ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8141888855)); `aarch64` not verified | Supported: `x86_64` and `aarch64` archives. CI: native release verification of v0.7.3 passed on both. Host: published v0.7.3 `aarch64` archive, 2026-11-20, 18 of 19 checks. `x86_64` on a real host: not verified | Supported: `x86_64-pc-windows-msvc` ZIP with the MSVC CRT linked statically. CI: native release verification of v0.7.3 passed. Host: v0.7.3 ZIP on Windows 11 Pro (no date); [v0.6.0-rc.3 clean-Windows acceptance](install.md#install-from-a-release-archive). Each candidate still needs [native verification and clean-host qualification](security/operations.md#windows-release-qualification) |

## Linux archive tests

The `linux-gnu` archives are built for glibc 2.28 or newer and the `linux-musl`
archives for Alpine. The systems below were tested on 2026-12-23 with
development builds from the release build script, in containers on one `x86_64`
host. Each run listed the rules, detected findings in a synthetic Codex session
and an OpenCode SQLite store, rotated the log, and refused to scan while
another process held the state lock. Systems not listed are untested. These runs
used the archive, not `scripts/install-telltale`, which needs GNU coreutils 9.2 or
newer. AlmaLinux 8, Ubuntu 20.04, Debian 11 and Amazon Linux 2023 have an older one;
[install the archive by hand](install.md#install-a-linux-archive-by-hand) there.

| Archive | Systems tested |
| --- | --- |
| `x86_64-unknown-linux-gnu` | AlmaLinux 8, Ubuntu 20.04, 24.04 and 26.04, Debian 11, Amazon Linux 2023, Fedora 45 |
| `aarch64-unknown-linux-gnu` | AlmaLinux 8, Ubuntu 20.04 and 26.04, Debian 11, Amazon Linux 2023, all under QEMU emulation |
| `x86_64-unknown-linux-musl` | Alpine 3.25, AlmaLinux 8, Ubuntu 20.04 and 26.04, Debian 11, Amazon Linux 2023, Fedora 45 |
| `aarch64-unknown-linux-musl` | None; only the `Linux release build` CI job builds and runs it |

## Hooks by harness

Host runs are real harness binaries under the canary method
([capability matrix](hooks/capability-matrix.md)), mostly with scripted
models, on development builds.

| Harness | Linux | macOS | Windows |
| --- | --- | --- | --- |
| [Claude Code](hooks/harnesses/claude-code.md) | Supported. CI: `Test`. Host: 2.1.318 with a live model, 2026-11-04 ([report](hooks/e2e/2026-11-04-claude-code-2.1.318.md)); 2.1.327, scripted model, 2026-11-17 ([report](hooks/e2e/2026-11-17-integrated-pilot.md)) | Adapter contract tests in the macOS lane. Harness: not verified | Adapter contract tests in `Windows tests`. Harness: not verified |
| [Copilot CLI](hooks/harnesses/copilot-cli.md) | Supported. CI: `Test`. Host: 1.0.105, scripted model, 2026-11-04 and 2026-11-17 ([report](hooks/e2e/2026-11-04-copilot-cli-1.0.105.md)) | Adapter contract tests in the macOS lane. Harness: not verified | Adapter contract tests in `Windows tests`; the hook runs under PowerShell. Harness and Windows paths: not verified |
| [Codex CLI](hooks/harnesses/codex-cli.md) | Supported. CI: `Test`. Host: 0.166.0, scripted model, 2026-11-04 and 2026-11-17 ([report](hooks/e2e/2026-11-04-codex-cli-0.166.0.md)) | Adapter contract tests in the macOS lane. Harness: not verified | Adapter contract tests in `Windows tests`; Windows tamper forms come from source only. Harness: not verified |
| [OpenCode v2 request-only pilot](hooks/harnesses/opencode.md) | Partial (pilot; manual plugin install, service mode unqualified). CI: `Test`, including the plugin tests. Host: 2.2.5 standalone, scripted model, 2026-11-17; 2.3.2 reruns ([report](hooks/e2e/2026-11-17-integrated-pilot.md)) | Partial (pilot). CI: macOS lane, including the plugin tests. Harness: not verified | Partial (pilot). The plugin tests do not run in CI. Harness: not verified |

## Known gaps

- **Windows Hooks evaluator:** the named-pipe transport is CI-tested only:
  no latency figures or harness runs on a Windows host. A same-user
  restricted process at the same integrity level is refused only by the
  server-process check
  ([threat model](security/hooks-threat-model.md)). Any failure still
  evaluates in-process ([architecture](hooks/architecture.md#platforms)).
- **OpenCode Hooks plugin on Windows:** the plugin starts its `telltale` child
  detached only on Unix, and on timeout it kills only the direct child, not
  its process tree. Windows subtree cleanup is not qualified
  ([plugin](../scripts/hooks/opencode-v2.mjs),
  [contract](hooks/harnesses/opencode.md#install-the-pilot)). Its tests use
  POSIX process groups and do not run in the Windows lanes.
- **No Hooks harness run on Windows or macOS.** All end-to-end harness runs so
  far were on Linux x86-64. Windows and macOS have unit and contract tests
  only.
- **Real hosts, 2026-12-28:** scan, watch, schedule and install ran from the published
  v0.9.0-rc.1 archives on one Mac and one Windows 11 machine, removal on the Windows
  one, and scan and watch on one Linux workstation, with made-up sessions
  ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8141888855)).
  Start at login, a reboot and sleep are not verified on a real host.
- **Windows durable outbox and Hooks access control lists:** synthetic tests
  only, with no native Windows end-to-end run.
- **Live session stores:** macOS has no live-store record. On Windows, only
  Codex, Claude Code, Pi and OpenCode discovery have bounded live runs. The
  OpenClaw stores have no Windows or macOS host validation
  ([boundary](source-validation-matrix.md#openclaw-compatibility-boundary)).
- **macOS watch:** FSEvents can miss commits to an open SQLite WAL, and lines
  appended to a JSONL session file that its harness keeps open. Watch samples
  the metadata of indexed `opencode.sqlite` stores and JSONL session files
  instead ([host root rules](session-sources.md#host-root-rules),
  [files kept open](install.md#session-files-kept-open-on-macos-and-windows)). Lines
  added to files that a writer kept open were all reported on a real Mac, with
  made-up sessions ([record](https://github.com/Dark-Roast-Cyber/telltale/issues/513#issuecomment-8098137838)).
- **Windows watch:** Windows can report lines appended to an open file
  [only once they are written to disk](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesw).
  Watch samples metadata there as on macOS. A commit that reuses the WAL of an
  open SQLite store without growing it can still be noticed late. Lines
  added to files kept open were all reported on a real Windows machine in the same
  run.
- **macOS output paths:** output filenames that differ only in non-ASCII
  characters are refused before writes.
- **Desktop app inventory:** desktop app bundles are probed on Windows only.
  Their macOS and Linux locations are not probed.
- **Windows process diagnostics:** `windows_peak_working_set` readings await
  native validation ([telemetry](telemetry-output.md)).
- **Hooks record feed:** macOS and Windows qualification of the persisted
  cursor and rotation recovery is pending
  ([embedding](embedding.md)).
- **Network filesystems** are unsupported for durable storage on every
  platform.
