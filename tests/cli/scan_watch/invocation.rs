//! Fixture-root refusal, help text and rejected arguments.

use super::*;

#[test]
fn scan_once_refuses_fixture_root_without_allow_fixtures() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--root",
            "tests/fixtures/session_stores",
            "--log-path",
        ])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to write fixture/demo data"));
    assert!(!log_path.exists());
}

#[test]
fn scan_once_refuses_marked_opencode_only_fixtures() {
    let temp = tempdir().unwrap();
    fs::create_dir(temp.path().join("opencode")).unwrap();
    fs::write(temp.path().join("opencode/opencode.db"), b"synthetic").unwrap();
    fs::write(temp.path().join(".telltale-fixtures"), b"").unwrap();
    let log = temp.path().join("events.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(temp.path())
        .arg("--log-path")
        .arg(&log)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("refusing to write fixture/demo data")
    );
    assert!(!log.exists());
}

#[test]
fn scan_once_allows_fixture_root_with_dry_run() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    // The flattened fixture layout alone makes this a fixture root.
    let root = temp.path().join("fixture-root");
    let sessions = root.join("codex/sessions/2026/04");
    fs::create_dir_all(&sessions).expect("fixture sessions");
    fs::copy(
        "tests/fixtures/session_stores/codex/sessions/2026/04/private-key-read.jsonl",
        sessions.join("private-key-read.jsonl"),
    )
    .expect("copy fixture session");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
        .arg(&root)
        .arg("--log-path")
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["event_type"], "health");
    assert_eq!(summary["source_counts"]["codex.jsonl"], 1);
    assert_eq!(summary["detection_count"], 1);
    assert!(!log_path.exists(), "dry-run must not write fixture events");
}

#[test]
fn watch_command_is_available_for_realtime_scans() {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["watch", "--help"])
        .output()
        .expect("run telltale watch help");

    assert!(
        output.status.success(),
        "watch help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Watch local session stores"));
    assert!(stdout.contains("--debounce-ms"));
    assert!(stdout.contains("--min-scan-interval-ms"));
    assert!(stdout.contains("--iterations"));
    assert!(stdout.contains("--client"));
    let flat = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("--initial-scan"));
    assert!(flat.contains("not counted by --iterations"), "{flat}");
    assert!(
        flat.contains("even when it handles a due heartbeat"),
        "{flat}"
    );
    assert!(flat.contains("liveness heartbeat scans count"), "{flat}");
    assert!(flat.contains("restart watch to apply"), "{flat}");
    assert!(flat.contains("CODEX_HOME"), "{flat}");
    assert!(flat.contains("COPILOT_HOME"), "{flat}");
    assert!(flat.contains("still apply"), "{flat}");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--help"])
        .output()
        .expect("run telltale scan help");
    let flat = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(flat.contains("--fail-on-source-errors"), "{flat}");
    assert!(flat.contains("Exit with status 3"), "{flat}");
    assert!(flat.contains("--dry-run writes nothing"), "{flat}");
    assert!(flat.contains("never scan state"), "{flat}");
}

#[test]
fn zero_iterations_are_rejected_before_any_output() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    fs::create_dir_all(root.join("codex/sessions")).expect("codex sessions dir");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    for args in [
        vec!["watch", "--iterations", "0"],
        vec!["watch", "--initial-scan", "--iterations", "0"],
        vec!["scan", "--interval-seconds", "1", "--iterations", "0"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(&args)
            .args(["--allow-fixtures", "--no-local-config", "--root"])
            .arg(&root)
            .arg("--log-path")
            .arg(&log_path)
            .arg("--state-path")
            .arg(&state_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn telltale")
            .wait_with_output_timeout(Duration::from_secs(30));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--iterations"),
            "{args:?}: {output:?}"
        );
        assert!(!log_path.exists() && !state_path.exists(), "{args:?}");
    }
}

trait WaitWithOutputTimeout {
    fn wait_with_output_timeout(self, timeout: Duration) -> std::process::Output;
}

impl WaitWithOutputTimeout for std::process::Child {
    /// A pre-fix binary waits for a change instead of exiting; never hang.
    fn wait_with_output_timeout(mut self, timeout: Duration) -> std::process::Output {
        let deadline = Instant::now() + timeout;
        while self.try_wait().expect("poll telltale").is_none() {
            if Instant::now() > deadline {
                fail_watch(&mut self, "telltale did not exit for an invalid value");
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.wait_with_output().expect("collect output")
    }
}
