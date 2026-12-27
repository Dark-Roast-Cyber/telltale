# ADR 0003: Per-invocation process now; long-lived evaluator next

Status: Accepted; evaluator implemented (2026-11-04)

## Context

Claude Code runs a command hook as a fresh process per event. Measured on a
4 vCPU container: `Pipeline::build()` 540-700 ms (about 230 ms without the
community package), scan of a 100-row window about 25-55 ms; end-to-end
PreToolUse hook p50 688 ms, PostToolUse p50 623 ms, lifecycle events 3 ms
(`scripts/hooks/bench-hook.sh`).

## Decision

Ship the simplest correct model first: one process per hook event that
builds the pipeline lazily (lifecycle events never build it). Next, add a
long-lived local evaluator (`telltale hooks serve`) holding one `Pipeline`,
reached over a user-private Unix socket, with the per-invocation path kept as
an automatic in-process fallback, so correctness never depends on the daemon.

## Rejected alternatives

- **Daemon only**: a missing daemon would turn into fail-open or fail-closed
  outages; the fallback keeps decisions correct, only slower.
- **Drop the community package to save 300 ms**: loses coverage; operators
  can still choose it (`telltale.community_rules = false`).
- **HTTP hook transport**: Claude Code supports HTTP hooks, but a network
  listener is a larger attack surface than a private socket and fails open on
  error in several harnesses.

## Consequences

About 1.3 s added per tool call (Pre + Post) until the evaluator lands.
Window scans grow linearly, so the window stays bounded.

## Outcome (implemented)

`telltale hooks serve` (`crates/telltale/src/hooks/evaluator.rs`) keeps one `Runtime` with a built
`Engine`. Measured with `scripts/hooks/bench-hook.sh`: PreToolUse p50 16-18 ms, p95
22-30 ms with the evaluator, against 672 ms in-process. Real Claude Code
2.1.318 sessions made every decision through an evaluator autostarted by
the session's first hook
(`docs/hooks/e2e/2026-11-04-claude-code-2.1.318-evaluator.summary.jsonl`).

Safety properties (protocol v2, after an independent review of v1 found a
stalled daemon could turn late answers into allows and a stale build could
keep serving old rules):

- Undelivered or rejected requests fall back to in-process evaluation:
  unreachable, untrusted, connect timeout, busy, expired, fingerprint
  mismatch, bad request. Every non-"ok" status means nothing was recorded.
- Each request carries a deadline. The daemon starts processing only before
  it, and one waiting for the serial `Runtime` is told `expired` by then, so a
  slow evaluation costs other sessions time, not their verdicts. The client waits
  a further 6 s margin. That is above the slowest evaluation measured up to 40
  busy processes on 20 logical CPUs, but a scan in flight cannot be stopped: an oversized
  call took the daemon up to 7.64 s at 80 busy and 9.42 s at 120 in the runs taken. An evaluation
  that would still answer after the client stopped waiting records nothing. So
  when a delivered request gets no answer, the session lock settles it: the
  client returns the decision the daemon recorded for this request, or evaluates
  the call in-process (`Runtime::handle_unanswered`). Each request has an ID of its
  own, kept with the decision until the call is over: call IDs repeat, and the
  source time of a decision can be ahead of the clock. Telemetry and the harness agree on
  each of these paths, and a stalled daemon cannot turn a deny into a failure
  policy's allow. Events other than a tool request get an error record only.
- The daemon waits 500 ms for a session's lock (held by a hook running in-process)
  while it holds the `Runtime`, then answers `busy`. A hook waits 10 s for it, then
  gets the strict policy (`state_lock_timeout`): harnesses run a call whose hook
  timed out. 10.5 s + 10 s + one evaluation stays under the 30 s fragments when the
  machine is not overloaded. Load stretches the evaluation, so the 10 s bounds the wait
  and not the hook: hooks that hit it took up to 40 s at 200 busy processes on 20
  logical CPUs (the hook `timeout` row of docs/security/hooks-threat-model.md).
- Reads run on a thread per connection (capped at 32) with a 5 s total
  deadline. Evaluation is serialized on one `Runtime`. A trickling client
  cannot stall other hooks (tested). `connect()` has a 500 ms timeout.
- Both ends check the peer's UID (`SO_PEERCRED` / `getpeereid`). That covers
  the race between the path check and `connect()`.
- The fingerprint covers the package version, the host build metadata and
  the executable's identity (see [ADR 0007](0007-hooks-inside-telltale.md); it
  replaced a source-hash build ID). It also covers config, referenced rule bytes,
  and every path input to `Engine::new`, including environment-derived
  defaults. The fingerprint is recomputed after the pipeline build, and the
  build is retried if a rule file changed during it.
- Relative configured paths are made absolute at load time.
- On fingerprint mismatch the daemon retires. It stops accepting, finishes
  in-flight requests, and exits; the next hook starts a current one.
- Clients connect only to a socket whose file and directory are owned by the
  same UID and are not group- or world-writable. A planted socket could
  otherwise answer "no opinion".
- Socket paths beyond the Unix limit fall back to a short per-user path.
  This was found in a real run, where every bind failed and each hook spawned
  a doomed daemon. Autostart has a 30 s backoff.
- The daemon exits when idle, when orphaned (its socket is gone or replaced,
  or its state dir is gone), and on SIGTERM/SIGINT. It removes its socket
  only if the inode is still the one it bound, so it never deletes a newer
  daemon's socket.

Residual risk: a call with no correlation id cannot be looked up, so if its
answer was only delayed the session gets a second decision, the later one being
what the harness was told. Where the client wait is below an evaluation's real
cost, calls fall back to in-process evaluation. That costs time, and under load the
time can reach the hook's `timeout`, where a killed hook leaves no record and the
call runs.

## Addendum 2026-11-29: Windows named-pipe transport

Windows had no evaluator: every evaluated hook built the pipeline in-process.
It now has the same evaluator over a named pipe. Protocol v2, the limits
(frame bound, 5 s server read deadline, 32 connections then `busy`, 500 ms
connect, 100 ms probe), the deadlines, the fingerprint retirement, the panic
retirement and the in-process fallback are shared code
(`evaluator/protocol.rs`, `evaluator/daemon.rs`); `evaluator/unix.rs` and
`evaluator/windows.rs` keep only the transport.

The Unix checks have these Windows counterparts:

- **Name.** `\\.\pipe\telltale-hooks-<digest>`, a SHA-256 over the user's
  SID and the configured endpoint path (`<state_dir>\evaluator.sock` unless
  `hooks.evaluator.socket` names another). No file is created at that path.
  Before hashing, the path is normalised as text only: made absolute, `.`
  and `..` resolved, a `\\?\` or `\\?\UNC\` prefix removed, `/` read as `\`,
  and case folded. Making it absolute uses `GetFullPathNameW` (through
  `std::path::absolute`), which also trims trailing dots and spaces from the
  last component and maps a device name such as `NUL` to `\\.\NUL`; case is
  folded with Rust's Unicode lowercasing, which differs from the file
  system's upcase table for a few characters. Nothing is read from the file
  system, so an 8.3 short name, a link or a junction still gives one
  directory a second pipe name (and a second evaluator). Hook and evaluator
  compute the key the same way, so none of this lets them disagree; at worst
  two endpoints the file system tells apart share a pipe name. The name is not
  secret; the checks below keep other users out.
- **Single instance.** The first instance is created with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the evaluator never joins a pipe it did
  not create. A name held by this user's live evaluator is reported as
  already running. A name whose every instance is busy, which is how a
  retiring evaluator still finishing its requests looks, is retried for up
  to the 5 s server read deadline; if it is still busy, binding fails. A
  busy pipe cannot be inspected, and a squatter that keeps its only instance
  connected to itself looks the same, so the autostart backoff is withdrawn
  then only on evidence that this user's evaluator is retiring: a retiring
  evaluator writes `evaluator.retiring` beside its pid file in the
  owner-only state directory, which a Low-integrity or AppContainer process
  cannot write, and removes it as it exits. The marker must be a regular
  file (not a link) younger than the 30 s backoff. Without it the backoff
  stays, so a squatter costs at most one pipeline build per backoff period,
  and a configuration change that meets a slow retirement costs up to 30 s
  of in-process evaluation. A name held by anything else fails binding at
  once, and the backoff stays. Every later instance must verify as private
  too.
- **Pipe ACL.** The user as owner and a protected DACL with one entry: read
  and write for the user. Unlike owner-only storage, no `SYSTEM` or
  `Administrators` entry: a pipe holds nothing a forwarder reads, and an
  entry would only let another identity send payloads the server refuses.
  The pipe carries a no-write-up mandatory label at the evaluator's own
  integrity level. `PIPE_REJECT_REMOTE_CLIENTS` refuses network clients.
- **Integrity.** The owner and DACL cannot tell the user's own processes
  from a sandboxed process of the same user (Low integrity, AppContainer,
  restricted token), which can create a pipe in the global namespace with
  the same owner and DACL. So every peer token must have the same user, an
  integrity level no lower than that of the process checking it, and be
  neither an AppContainer nor a restricted token. A pipe whose mandatory
  label is below the checking process's level is refused; a pipe with no
  label counts as Medium. A sandboxed squatter can therefore keep the
  evaluator from starting (`serve` fails to bind), but never receives a
  payload or decides a verdict: hooks evaluate in-process.
  Residual risk: a restricted token at the hook's own integrity level (no
  lower) creates pipes with no label or one at that level, so it passes the
  label check, and only the server token check refuses it. That check reads
  the server's process ID from `GetNamedPipeServerProcessId`, which the
  pipe's server end reports itself; a squatter that could make it name
  another, unrestricted process of the user would be trusted with payloads
  and answers. Such a token may also be able to write the state directory
  (if its restricting SIDs include the user), and so the retiring marker.
  Low-integrity and AppContainer squatters do not depend on the process ID:
  the label check refuses them first. Sandboxes in common use run
  restricted tokens at Low or Untrusted integrity.
- **Client identity** (the server's `peer_uid`). Per connection, the server
  impersonates the client at identification level and compares the token
  with its own as above. Windows allows that only after a read, so the
  server reads the first request byte first and keeps it. It does not use
  the client's process ID, which a client can set.
- **Server identity** (the client's `trusted` and `peer_uid`). Before
  sending anything, the client requires the pipe to be owned by the user,
  to grant no one else and to carry a label no lower than the client's
  level, and the server process's token (`GetNamedPipeServerProcessId`) to
  pass the same comparison. It opens the pipe with `SECURITY_SQOS_PRESENT |
  SECURITY_IDENTIFICATION`, so a server can identify the hook but not act as
  it.
- **Deadlines.** Reads, writes and the wait for a client are overlapped
  I/O with a deadline; on expiry they are cancelled with `CancelIoEx` and
  waited for before their buffers go. An operation that completes while
  being cancelled keeps the bytes it moved. Connecting waits for a free
  instance only up to the connect timeout. (On Unix, a write waits for room
  with `poll` and sends without blocking, because the kernel applies a send
  timeout to each wait for buffer space rather than to the whole send. A
  peer that closed gets `EPIPE`, never `SIGPIPE`: `MSG_NOSIGNAL` on each
  send, or `SO_NOSIGPIPE` on each stream on Apple platforms, because the
  client is public API and its host may not ignore the signal.)
- **Autostart.** `CreateProcessW` with no handle inheritance and no standard
  handles, detached from the console, in a new process group, and broken
  away from the hook's job where the job allows it. Like on Unix, it starts
  in the hook's working directory, so relative configured paths are made
  absolute against the same directory as in the hook. Once its configuration
  is built it moves to the executable's directory, so it does not keep the
  project directory open. It holds none of the harness's pipes.

Differences that remain: nothing can remove or replace the pipe while the
evaluator runs, so it is orphaned only when its state directory goes; a
terminated evaluator leaves its pid file. Where the hook and the evaluator
differ in elevation, an elevated hook refuses an evaluator at a lower
integrity level, and a hook may be unable to open the pipe or read the
server's token. It then treats the evaluator as untrusted and evaluates
in-process until that evaluator exits idle. The Windows executable identity
in the fingerprint now includes the volume serial number and file index, so
a replaced binary with the same size and modification time does not share
an evaluator.

Evidence: Windows CI unit tests against real pipes, including a pipe made
by a thread impersonating this process's token lowered to Low integrity, and
binary tests through `telltale hooks serve`, autostart, and a real
`telltale hooks serve` started with `CreateProcessAsUserW` at Low integrity
and, separately, with a restricted token at the test's own level; a hook
refuses each before evaluating in-process. A busy, self-connected
Low-integrity squatter makes `serve` fail and leaves the backoff, and a real
retiring evaluator with a request in flight releases it. No AppContainer
process is started by a test; that check is covered by a unit test of the
comparison only. There are no Windows latency
figures and no real harness run on Windows yet.
