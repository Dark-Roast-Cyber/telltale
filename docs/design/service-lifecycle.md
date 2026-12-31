# Design note: service lifecycle in the binary (provisional)

Status: proposal, not accepted. Issues: service lifecycle (#491), first-run
experience (#493), hosted installers (#492).

The implementing agent should treat this as a starting point and adjust it
after reading the current scripts and testing on each OS.

## Problem

There is no `telltale service` command. Scheduling lives in about 3,300 lines
across three languages:

- `scripts/install-telltale` (bash, Linux systemd user timer, `--with-timer`)
- `scripts/telltale-launch-agent` (macOS LaunchAgent)
- `install-telltale.ps1 -WithScheduledTask` and `scripts/windows-lifecycle.ps1`
  (Windows Task Scheduler)

macOS has no installer or uninstaller and Linux has no uninstaller
(`docs/platform-support.md`). Users cannot go from nothing to scheduled
scanning, and back, in one command.

## Goals

- `telltale service install|enable|disable|status|logs|uninstall`, user scope
  by default and no administrator rights.
- One backend per OS: systemd user unit, launchd LaunchAgent, per-user
  Task Scheduler task.
- Idempotent commands. `uninstall` removes only what Telltale created.
- `status` (and `status --json` for hosts and scripts) reports backend,
  installed, running, version, last run, last error, last finding, log path,
  and on Linux whether linger is on.
- The scripts shrink to download, verify checksum and attestation, then run
  `telltale setup --yes`.

## Proposed direction

- Default mode runs `telltale watch` under the service manager with restart on
  failure. `--mode schedule` keeps the current `scan --once` timer.
- Generate unit, plist and task definitions from Rust templates kept under
  `src/service/` with golden tests; no shelling out to editors.
- Record what was created in a small manifest in the Telltale state directory,
  so `uninstall` removes exactly that.
- Windows: prefer the Task Scheduler COM API through an existing crate over
  shelling out to `schtasks.exe`; keep unsafe code in one module if needed.
- CI: run enable, status, disable, uninstall against the real service manager
  in the Linux, macOS and Windows lanes.

## Out of scope

- System-wide (`--system`) installs, until the user-scope path is qualified.
- Installing or managing third-party shippers.

## Acceptance

A clean host on each OS goes from nothing to a running service with one
command and back to nothing with one command, and `status` explains every
failure it finds with the command that fixes it.
