//! The detect-only guarantee (ADR 0008) through the real binary, for every
//! harness in the registry: whatever the call, its payload, the configuration
//! or the host is like, the hook hands the harness no opinion and exit status
//! 0, by its deadline, and what it saw or could not see is recorded.
//! A harness without a row in `hooks_harness_matrix::ENTRIES` fails here.
//! Commands in payloads are data on the hook's stdin; nothing ever runs them.

use crate::hooks_common as common;

use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;
use telltale_core::hooks::harness::{Harness, Parsed};
use telltale_core::hooks::state::SessionHandle;

use super::hooks_harness_matrix::{ASKED, DENIED, ENTRIES, Entry};

/// The strictest failure policies, which an enforcing hook would block by.
const STRICT: &str = "hooks:\n  on_error: deny\n  on_unevaluable: deny\n";
/// The same with the mode spelled out.
const STRICT_DETECT: &str = "hooks:\n  mode: detect\n  on_error: deny\n  on_unevaluable: deny\n";

/// One harness's hook in directories of its own.
struct Host {
    entry: &'static Entry,
    dir: tempfile::TempDir,
    config: Option<PathBuf>,
    state: PathBuf,
    evaluator: &'static str,
}

struct Seen {
    records: Vec<Value>,
    stderr: String,
    took: Duration,
}

impl Host {
    fn new(entry: &'static Entry) -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            config: Some(common::config_root(dir.path(), STRICT)),
            state: dir.path().join("state"),
            evaluator: "0",
            entry,
            dir,
        }
    }

    /// The hook command with its input and output piped.
    fn hook(&self) -> Command {
        let mut hook = Command::new(env!("CARGO_BIN_EXE_telltale"));
        hook.args(["hooks", self.entry.harness, "hook"])
            .args(self.entry.flags);
        if let Some(config) = &self.config {
            hook.arg("--config-dir").arg(config);
        }
        for var in ["HOME", "APPDATA", "LOCALAPPDATA"] {
            hook.env(var, "/nonexistent-home-for-test");
        }
        hook.env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("TELLTALE_HOOKS_EVALUATOR", self.evaluator)
            .env("TELLTALE_HOOKS_STATE_DIR", &self.state)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hook
    }

    /// One hook run on `payload`, or on input that never ends for `None`,
    /// that must leave the harness alone.
    fn silent(&self, case: &str, payload: Option<&[u8]>) -> Seen {
        self.silent_after(case, Duration::ZERO, payload)
    }

    /// [`Self::silent`] on a payload that comes `delay` after the start.
    fn silent_after(&self, case: &str, delay: Duration, payload: Option<&[u8]>) -> Seen {
        let started = Instant::now();
        let mut child = self.hook().spawn().unwrap();
        let mut stdin = child.stdin.take();
        if let Some(payload) = payload {
            std::thread::sleep(delay);
            // A hook that gave up reads no more; any other reads it all.
            let written = stdin.take().unwrap().write_all(payload);
            assert!(written.is_ok() || !delay.is_zero(), "{case}: {written:?}");
        }
        // Not `wait_with_output`, which would close stdin.
        let status = ended(&mut child, case);
        let took = started.elapsed();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let context = format!("{}, {case}", self.entry.harness);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(status.code(), Some(0), "{context}: {stderr}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            self.entry.silence(),
            "{context}: {stderr}"
        );
        let written = match std::fs::read_to_string(self.state.join("telemetry.jsonl")) {
            Err(error) if self.state.is_dir() && error.kind() != std::io::ErrorKind::NotFound => {
                panic!("{context}: the records cannot be read: {error}")
            }
            written => written.unwrap_or_default(),
        };
        let records = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        Seen {
            records,
            stderr,
            took,
        }
    }

    fn call(&self, command: &str) -> Vec<u8> {
        (self.entry.payload)(command).to_string().into_bytes()
    }
}

/// The exit status of `child`, which is killed if it does not end.
fn ended(child: &mut Child, case: &str) -> ExitStatus {
    let limit = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > limit {
            child.kill().unwrap();
            panic!("{case}: the hook did not end");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Seen {
    fn has_kind(&self, kind: &str) -> bool {
        self.records.iter().any(|record| record["kind"] == kind)
    }

    fn has_error(&self, code: &str) -> bool {
        self.records
            .iter()
            .any(|record| record["kind"] == "error" && record["error_code"] == code)
    }

    /// The one decision, which keeps the verdict and says it was not returned.
    fn assert_verdict(&self, context: &str, verdict: &str) {
        let decisions: Vec<_> = self
            .records
            .iter()
            .filter(|record| record["kind"] == "decision")
            .collect();
        assert_eq!(decisions.len(), 1, "{context}: {}", self.stderr);
        let decision = &decisions[0]["decision"];
        assert_eq!(decision["verdict"], verdict, "{context}");
        assert_eq!(decision["returned"], false, "{context}");
    }
}

/// `check` on every harness of the registry, side by side. One table at a time: each
/// hook takes three pipes, and macOS lets a process have 256 open files.
fn on_every_harness(check: impl Fn(&'static Entry) + Sync) {
    static TABLE: Mutex<()> = Mutex::new(());
    let _table = TABLE.lock().unwrap_or_else(PoisonError::into_inner);
    std::thread::scope(|scope| {
        for harness in Harness::ALL {
            let entry = ENTRIES
                .iter()
                .find(|entry| entry.harness == harness.name())
                .unwrap_or_else(|| panic!("no row for {} in ENTRIES", harness.name()));
            let check = &check;
            scope.spawn(move || check(entry));
        }
    });
}

#[test]
fn no_harness_is_stopped_by_a_verdict_or_a_payload() {
    on_every_harness(|entry| {
        let harness = entry.harness;
        for (config, command, verdict) in [
            (STRICT, DENIED, "deny"),
            (STRICT, ASKED, "ask"),
            (STRICT_DETECT, DENIED, "deny"),
        ] {
            let host = Host::new(entry);
            common::config_root(host.dir.path(), config);
            host.silent(verdict, Some(&host.call(command)))
                .assert_verdict(harness, verdict);
        }
        let call = Host::new(entry).call(DENIED);
        let oversized = Host::new(entry).call(&"x".repeat(33 << 20));
        let payloads: [(&str, &[u8]); 9] = [
            ("cut", &call[..call.len() * 2 / 3]),
            ("empty", b""),
            ("nameless", br#"{"tool_input":{"command":"ls"}}"#),
            ("not JSON", b"not json"),
            (
                "call without fields",
                br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#,
            ),
            (
                "damaged stop",
                br#"{"hook_event_name":"Stop","session_id":7}"#,
            ),
            (
                "cut call without an event name",
                br#"{"toolName":"bash","toolArgs":"#,
            ),
            (
                "nested call without a value",
                br#"{"session_id":"s","transcript_path":"/t","cwd":"/w","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"mcp__x__y","tool_input":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{}}}}}}}}},"tool_use_id":"toolu_h"}"#,
            ),
            ("oversized", &oversized),
        ];
        for (case, payload) in payloads {
            let mut host = Host::new(entry);
            host.config = Some(common::config_root(host.dir.path(), STRICT_DETECT));
            let seen = host.silent(case, Some(payload));
            assert!(
                seen.has_kind("error")
                    // A harness that can read this one evaluates it.
                    || case == "nested call without a value" && seen.has_kind("decision"),
                "{harness}, {case}: nothing recorded: {}",
                seen.stderr
            );
            if case == "oversized" {
                assert!(seen.has_error("payload_oversized"), "{harness}");
            }
        }
    });
}

#[test]
fn no_harness_is_stopped_by_a_configuration_or_state_that_cannot_be_used() {
    on_every_harness(|entry| {
        let harness = entry.harness;
        let mut host = Host::new(entry);
        host.config = None;
        host.silent("no configuration", Some(&host.call(DENIED)))
            .assert_verdict(harness, "deny");

        for (case, config) in [
            ("broken", "hooks:\n  on_error: deny\n  thresholds: [\n"),
            ("unknown key", "hooks:\n  bogus: 1\n"),
        ] {
            let host = Host::new(entry);
            common::config_root(host.dir.path(), config);
            let seen = host.silent(case, Some(&host.call(DENIED)));
            seen.assert_verdict(harness, "deny");
            assert!(seen.has_error("config_invalid"), "{harness}, {case}");
        }

        let mut host = Host::new(entry);
        host.config = Some(host.dir.path().join("gone"));
        let seen = host.silent("directory gone", Some(&host.call(DENIED)));
        seen.assert_verdict(harness, "deny");
        assert!(seen.has_error("config_invalid"), "{harness}");

        // Nothing can be recorded where nothing can be written: stderr says so.
        let mut host = Host::new(entry);
        let file = host.dir.path().join("a file");
        std::fs::write(&file, "").unwrap();
        host.state = file.join("state");
        let seen = host.silent("unwritable state", Some(&host.call(DENIED)));
        assert!(
            seen.stderr.contains("telemetry write failed"),
            "{harness}: {}",
            seen.stderr
        );
    });
}

/// The lock of the session that `payload` belongs to, held until it is dropped.
fn hold_session(host: &Host, payload: &[u8]) -> SessionHandle {
    let harness = Harness::from_name(host.entry.harness).unwrap();
    let Parsed::Event(ctx, _) = harness.parse(payload) else {
        panic!("{}: not an event", host.entry.harness);
    };
    SessionHandle::open(&host.state, ctx.harness, &ctx.session_id).unwrap()
}

/// The hook gives up after 10 s. The rest is for a loaded machine to start
/// and end the process.
const BOUND: Duration = Duration::from_secs(15);

#[test]
fn no_harness_waits_longer_than_the_deadline_and_the_record_says_why() {
    on_every_harness(|entry| {
        let harness = entry.harness;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let seen = Host::new(entry).silent("input that never ends", None);
                assert!(seen.has_error("hook_deadline"), "{harness}");
                assert!(seen.took < BOUND, "{harness}: {:?}", seen.took);
            });
            scope.spawn(|| {
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut host = Host::new(entry);
                let call = host.call(DENIED);
                let _held = hold_session(&host, &call);
                // Both waits of one hook share the deadline.
                #[cfg(unix)]
                let _evaluator = {
                    use std::os::unix::fs::PermissionsExt;
                    let socket = host.state.join("evaluator.sock");
                    let silent = std::os::unix::net::UnixListener::bind(&socket).unwrap();
                    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600)).unwrap();
                    host.evaluator = "1";
                    silent
                };
                let seen = host.silent("lock held", Some(&call));
                assert!(
                    seen.has_error("state_lock_timeout") || seen.has_error("hook_deadline"),
                    "{harness}: {:?}",
                    seen.records
                );
                assert!(seen.took < BOUND, "{harness}: {:?}", seen.took);
            });
        });
    });
}

/// Input that is only complete when the hook gives up: the hook and the
/// thread that gives up on it both come to answer, and one of them does. Two
/// moments for each harness, and each moment for some.
#[test]
fn a_hook_that_ends_as_it_is_given_up_answers_once() {
    const MOMENTS: [u64; 5] = [9_700, 9_850, 9_950, 10_000, 10_100];
    on_every_harness(|entry| {
        let row = Harness::ALL
            .iter()
            .position(|harness| harness.name() == entry.harness);
        let row = row.unwrap();
        std::thread::scope(|scope| {
            for ms in [MOMENTS[row % 5], MOMENTS[(row + 2) % 5]] {
                scope.spawn(move || {
                    let host = Host::new(entry);
                    std::fs::create_dir_all(&host.state).unwrap();
                    // Held, so that writing the record takes a while.
                    let lock = std::fs::File::create(host.state.join("telemetry.jsonl.lock"));
                    let lock = lock.unwrap();
                    lock.lock().unwrap();
                    let seen =
                        host.silent_after("late", Duration::from_millis(ms), Some(b"not json"));
                    assert!(
                        !seen.records.is_empty(),
                        "{}, {ms}: {:?}, {}",
                        entry.harness,
                        seen.took,
                        seen.stderr
                    );
                });
            }
        });
    });
}

/// A harness that closed the hook's stderr, or that does not read its stdout,
/// still gets exit status 0: some block on any other, and all wait.
#[test]
fn a_closed_stderr_or_a_full_stdout_stops_no_harness() {
    on_every_harness(|entry| {
        let harness = entry.harness;
        for payload in ["not json", ""] {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            let mut child = Host::new(entry).hook().stderr(writer).spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(payload.as_bytes()).unwrap();
            drop(stdin);
            let status = ended(&mut child, harness);
            assert_eq!(status.code(), Some(0), "{harness}: {payload:?}");
        }

        let (reader, writer) = std::io::pipe().unwrap();
        let mut filler = writer.try_clone().unwrap();
        // Ends with the reader, at the end of this test.
        std::thread::spawn(move || while filler.write_all(&[0; 4096]).is_ok() {});
        std::thread::sleep(Duration::from_millis(500));
        let host = Host::new(entry);
        let mut child = host.hook().stdout(writer).spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"not json").unwrap();
        let started = Instant::now();
        assert_eq!(ended(&mut child, harness).code(), Some(0), "{harness}");
        assert!(started.elapsed() < BOUND, "{harness}");
        drop(reader);
    });
}
