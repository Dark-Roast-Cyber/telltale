use super::*;

use telltale_detect::allowlist::{SuppressionMatch, suppress_detection};

fn obsolete_schema_record(version: &str, canary: &str) -> String {
    serde_json::json!({
        "schema_version": version,
        "event_id": canary,
        "event_type": "detection",
        "timestamp": "2026-05-01T00:00:00Z",
        "severity": "critical",
        "risk_score": 95,
        "client": "codex",
        "session_id": canary,
        "rule_ids": ["mcp.test"],
        "evidence": [{"field": "tool_result", "redacted_value": canary}],
    })
    .to_string()
}

fn assert_obsolete_schema_rejected(output: &std::process::Output, canary: &str) {
    assert!(
        !output.status.success(),
        "obsolete schema was accepted: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.stdout.is_empty(),
        "obsolete schema produced stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unsupported_schema_version"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains(canary),
        "stderr echoed a record canary: {stderr}"
    );
    assert!(
        !stderr.contains("jsonschema"),
        "stderr leaked a schema instance error: {stderr}"
    );
}

fn assert_directory_unchanged(path: &std::path::Path, before: &[String]) {
    let mut names = fs::read_dir(path)
        .expect("read directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, before);
}

#[cfg(unix)]
#[test]
fn export_rejects_fifo_without_waiting_for_a_writer() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("synthetic.fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut child = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--format", "summary", "--log-path"])
        .arg(fifo)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    let timed_out = loop {
        if child.try_wait().unwrap().is_some() {
            break false;
        }
        if started.elapsed() > std::time::Duration::from_secs(15) {
            child.kill().unwrap();
            break true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let output = child.wait_with_output().unwrap();
    assert!(!timed_out, "FIFO export waited for a writer");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("regular file"));
    assert!(output.stdout.is_empty());
}

#[test]
fn export_help_mentions_client_for_ambiguous_timeline_session_ids() {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--help"])
        .output()
        .expect("run telltale export help");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Requires --session-id to select a single session"));
    assert!(stdout.contains("add --client when a session id is ambiguous across clients"));
}

#[test]
fn top_level_version_prints_canonical_package_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("--version")
        .output()
        .expect("run telltale --version");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!(
            "telltale {} ({})",
            env!("CARGO_PKG_VERSION"),
            env!("TELLTALE_GIT_HASH")
        )
    );
    assert!(
        output.stderr.is_empty(),
        "telltale --version should not write stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn top_level_help_uses_canonical_invocation_name() {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("--help")
        .output()
        .expect("run telltale --help");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with(
            "Telltale detection layer for AI coding agent sessions\n\nUsage: telltale"
        )
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn executable_has_deterministic_safe_rule_listing_behavior() {
    let args = ["rules", "list", "--no-local-config"];
    let first = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(args)
        .output()
        .expect("run telltale rules list");
    let second = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(args)
        .output()
        .expect("run telltale rules list");

    assert_eq!(first.status, second.status);
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
}

#[test]
fn status_reports_latest_health_event() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let scan = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--log-path",
        ])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale scan");
    assert!(
        scan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let status = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("status")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(&state_path)
        .output()
        .expect("run telltale status");
    assert!(
        status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let summary: Value = serde_json::from_slice(&status.stdout).expect("status json");

    assert_eq!(summary["status"], "ok");
    assert_eq!(summary["log_path"], "[sensitive-path]");
    assert_eq!(summary["state_path"], "[sensitive-path]");
    assert!(summary["last_scan_time"].as_str().is_some());
    assert_eq!(summary["health_component"], "scanner");
    assert_eq!(summary["health_check_name"], "source_discovery");
    assert_eq!(summary["health_check_status"], "ok");
    assert_eq!(summary["active_policy_name"], Value::Null);
    assert_eq!(summary["rule_count"], crate::default_rule_count());
    assert!(
        summary["detection_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert_eq!(summary["threshold_config"]["low"], 20);
    assert_eq!(summary["threshold_config"]["medium"], 50);
    assert_eq!(summary["threshold_config"]["high"], 70);
    assert_eq!(summary["threshold_config"]["critical"], 90);
    assert_eq!(summary["source_counts"]["codex.jsonl"], 50);
    assert_eq!(summary["source_counts"]["opencode.sqlite"], 1);
    assert!(
        summary["source_counts"]
            .get("copilot.copilot_process_log")
            .is_none()
    );
}

#[test]
fn status_accounts_native_health_and_rejects_obsolete_journals() {
    let native_activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000012",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "native-session",
        &[],
    )
    .to_string();
    let native_health_before = native_test_event(
        "health",
        "telltale-00000000-0000-4000-8000-000000000014",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "scanner",
        "scanner",
        &[],
    )
    .to_string();
    let native_detection_after_first_health = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000015",
        "2026-05-01T00:01:00.000Z",
        "critical",
        "codex",
        "native-session",
        &["rule.status"],
    )
    .to_string();
    let native_health_last = native_test_event(
        "health",
        "telltale-00000000-0000-4000-8000-000000000016",
        "2026-05-01T00:02:00.000Z",
        "informational",
        "scanner",
        "scanner",
        &[],
    )
    .to_string();
    let detection_after_last_health = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000017",
        "2026-05-01T00:03:00.000Z",
        "high",
        "codex",
        "native-session",
        &["rule.status"],
    )
    .to_string();

    let run_status = |contents: &[u8]| {
        let temp = tempdir().expect("tempdir");
        let log_path = temp.path().join("path-canary-events.jsonl");
        let state_path = temp.path().join("state.json");
        fs::write(&log_path, contents).expect("write status fixture");
        let before = fs::read(&log_path).expect("read status fixture");
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["status", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .output()
            .expect("run status");
        assert_eq!(fs::read(&log_path).expect("reread journal"), before);
        assert!(!state_path.exists());
        (temp, output)
    };

    let (_empty_temp, empty) = run_status(b"");
    assert!(!empty.status.success());
    assert!(empty.stdout.is_empty());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("no_native_health"));

    let (_native_temp, native_without_health) = run_status(native_activity.as_bytes());
    assert!(!native_without_health.status.success());
    assert!(native_without_health.stdout.is_empty());
    assert!(String::from_utf8_lossy(&native_without_health.stderr).contains("no_native_health"));

    let reset = format!(
        "{native_health_before}\r\n{native_detection_after_first_health}\r\n{native_health_last}"
    );
    let (_reset_temp, reset_status) = run_status(reset.as_bytes());
    assert!(reset_status.status.success());
    let reset_summary: Value = serde_json::from_slice(&reset_status.stdout).expect("status JSON");
    assert_eq!(reset_summary["status"], "ok");
    assert_eq!(reset_summary["last_scan_time"], "2026-05-01T00:02:00.000Z");
    assert_eq!(reset_summary["detection_count"], 0);
    assert_ne!(reset_summary["status"], "historical_only");

    let since_last_health = format!("{native_health_last}\n{detection_after_last_health}");
    let (_since_temp, since_status) = run_status(since_last_health.as_bytes());
    assert!(since_status.status.success());
    let since_summary: Value = serde_json::from_slice(&since_status.stdout).expect("status JSON");
    assert_eq!(since_summary["status"], "ok");
    assert_eq!(since_summary["detection_count"], 1);

    for version in ["1.0", "2.0"] {
        let canary = format!("obsolete-status-canary-{version}");
        let obsolete = obsolete_schema_record(version, &canary);
        let (_old_temp, old_only) = run_status(format!("{obsolete}\n").as_bytes());
        assert_obsolete_schema_rejected(&old_only, &canary);
        assert!(!String::from_utf8_lossy(&old_only.stderr).contains("path-canary"));
        assert!(!String::from_utf8_lossy(&old_only.stderr).contains("historical_only"));

        let mixed = format!("{native_health_last}\r\n{obsolete}\n");
        let (_mixed_temp, mixed_status) = run_status(mixed.as_bytes());
        assert_obsolete_schema_rejected(&mixed_status, &canary);
        assert!(!String::from_utf8_lossy(&mixed_status.stdout).contains("\"status\""));
    }
}

#[test]
fn status_dispatch_rejects_unknown_schema_versions_strictly() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    fs::write(
        &log_path,
        serde_json::json!({
            "schema_version": "9.0",
            "event_id": "unknown-version",
            "event_type": "health",
            "timestamp": "2026-05-01T00:00:00Z",
            "severity": "informational",
            "risk_score": 0,
            "client": "scanner",
            "session_id": "scanner"
        })
        .to_string(),
    )
    .expect("write unknown-version log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["status", "--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run status");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown_requested_schema_version"));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("jsonschema"));

    for (label, body) in [
        (
            "missing_schema_version",
            r#"{"event_id":"missing-version-canary","event_type":"health"}"#,
        ),
        (
            "invalid_schema_version_type",
            r#"{"schema_version":7,"event_id":"typed-version-canary","event_type":"health"}"#,
        ),
    ] {
        fs::write(&log_path, body).expect("write rejected version");
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["status", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .output()
            .expect("run status");
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(label), "{stderr}");
        assert!(!stderr.contains("canary"), "{stderr}");
        assert!(!stderr.contains("jsonschema"), "{stderr}");
    }
}

#[test]
fn obsolete_schema_after_native_prefix_fails_closed_without_output_or_mutation() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("path-canary-events.jsonl");
    let state_path = temp.path().join("absent-state.json");
    let health = native_test_event(
        "health",
        "telltale-00000000-0000-4000-8000-000000000021",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "scanner",
        "scanner",
        &[],
    );
    let first = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000022",
        "2026-05-01T00:00:00.000Z",
        "critical",
        "codex",
        "native-prefix-session",
        &["mcp.test"],
    );
    let second = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000023",
        "2026-05-01T00:20:00.000Z",
        "high",
        "codex",
        "native-prefix-other",
        &["mcp.test"],
    );
    let names_before = {
        let mut names = fs::read_dir(temp.path())
            .expect("read directory")
            .map(|entry| {
                entry
                    .expect("directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    for version in ["1.0", "2.0"] {
        let canary = format!("obsolete-export-canary-{version}");
        let bytes = format!(
            "{health}\n{first}\n{second}\n{}\n",
            obsolete_schema_record(version, &canary)
        )
        .into_bytes();
        fs::write(&log_path, &bytes).expect("write prefixed obsolete journal");
        let modes = [
            vec!["export", "--log-path"],
            vec!["export", "--format", "jsonl", "--log-path"],
            vec!["export", "--format", "elastic-bulk", "--log-path"],
            vec!["export", "--format", "summary", "--log-path"],
            vec![
                "export",
                "--timeline",
                "--session-id",
                "native-prefix-session",
                "--log-path",
            ],
            vec![
                "export",
                "--timeline",
                "--session-id",
                "native-prefix-session",
                "--format",
                "timeline-text",
                "--log-path",
            ],
            vec!["export", "--correlate", "--log-path"],
            vec!["status", "--log-path"],
        ];
        for mode in modes {
            let is_status = mode[0] == "status";
            let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
            command.args(mode).arg(&log_path);
            if is_status {
                command.args(["--state-path"]).arg(&state_path);
            }
            let output = command.output().expect("run obsolete-schema command");
            assert_obsolete_schema_rejected(&output, &canary);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("path-canary"), "{stderr}");
            assert!(!stderr.contains("historical_only"), "{stderr}");
            assert_eq!(fs::read(&log_path).expect("journal unchanged"), bytes);
            assert!(!state_path.exists());
            assert_directory_unchanged(temp.path(), &{
                let mut expected = names_before.clone();
                expected.push("path-canary-events.jsonl".to_string());
                expected.sort();
                expected
            });
        }
    }
}

#[test]
fn status_rejects_invalid_jsonl() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    fs::write(
        &log_path,
        [
            native_test_event(
                "health",
                "telltale-00000000-0000-4000-8000-000000000001",
                "2026-05-01T00:00:00.000Z",
                "informational",
                "scanner",
                "scanner",
                &[],
            )
            .to_string(),
            "{not-json".to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let status = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("status")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(&state_path)
        .output()
        .expect("run telltale status");

    assert!(!status.status.success());
    assert!(
        String::from_utf8_lossy(&status.stderr).contains("invalid JSONL"),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn export_rejects_invalid_jsonl() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        [
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000002",
                "2026-05-01T00:00:00.000Z",
                "critical",
                "codex",
                "session-a",
                &["mcp.test"],
            )
            .to_string(),
            "{not-json".to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .output()
        .expect("run telltale export");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid JSONL"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn export_filters_jsonl_by_event_fields() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        [
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000013",
                "2026-05-01T00:00:00.000Z",
                "critical",
                "codex",
                "session-a",
                &["mcp.test"],
            )
            .to_string(),
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000003",
                "2026-05-01T00:10:00.000Z",
                "high",
                "opencode",
                "session-b",
                &["secret.test"],
            )
            .to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args([
            "--severity",
            "CRITICAL",
            "--client",
            "codex",
            "--session-id",
            "session-a",
            "--rule-id",
            "mcp.test",
            "--since",
            "2026-05-01T00:00:00Z",
            "--until",
            "2026-05-01T00:00:00Z",
        ])
        .output()
        .expect("run telltale export");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("exported json"))
        .collect::<Vec<_>>();

    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["session_id"], "session-a");
    assert_eq!(lines[0]["rule_ids"][0], "mcp.test");
}

#[test]
fn export_session_filter_accepts_raw_and_reported_ids_without_cross_matching() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let raw = "MixedCaseFixture01";
    let session = |event_id: &str, session_id: &str| {
        native_test_event(
            "detection",
            event_id,
            "2026-05-01T00:00:00.000Z",
            "critical",
            "opencode",
            session_id,
            &["mcp.test"],
        )
    };
    let mixed = session("telltale-00000000-0000-4000-8000-000000000031", raw);
    let reported = mixed["session_id"]
        .as_str()
        .expect("session id")
        .to_string();
    assert_ne!(reported, raw, "fixture must report a hash");
    let impostor = session("telltale-00000000-0000-4000-8000-000000000032", &reported);
    fs::write(&log_path, format!("{mixed}\n{impostor}\n")).expect("write log");

    for filter in [raw, reported.as_str()] {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["export", "--log-path"])
            .arg(&log_path)
            .args(["--session-id", filter])
            .output()
            .expect("run telltale export");
        assert!(output.status.success(), "filter {filter}");
        let event_ids = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).expect("exported json")["event_id"].clone()
            })
            .collect::<Vec<_>>();
        assert_eq!(event_ids, [mixed["event_id"].clone()], "filter {filter}");
    }
}

const MIXED_FORM_SESSION: &str = "MixedCaseFixture01";

/// One mixed-case session stored once raw, as older versions wrote it, and
/// once in its reported marker form. Returns the journal and the marker.
fn mixed_form_session_journal(dir: &std::path::Path) -> (std::path::PathBuf, Value) {
    let log_path = dir.join("telltale-events.jsonl");
    let detection = |event_id: &str, timestamp: &str| {
        native_test_event(
            "detection",
            event_id,
            timestamp,
            "critical",
            "opencode",
            MIXED_FORM_SESSION,
            &["mcp.test"],
        )
    };
    let reported_row = detection(
        "telltale-00000000-0000-4000-8000-000000000041",
        "2026-05-01T00:10:00.000Z",
    );
    let mut raw_row = detection(
        "telltale-00000000-0000-4000-8000-000000000042",
        "2026-05-01T00:00:00.000Z",
    );
    raw_row["session_id"] = Value::String(MIXED_FORM_SESSION.to_string());
    fs::write(&log_path, format!("{raw_row}\n{reported_row}\n")).expect("write log");
    (log_path, reported_row["session_id"].clone())
}

fn export_log(log_path: &std::path::Path, args: &[&str]) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(log_path)
        .args(args)
        .output()
        .expect("run telltale export");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn timeline_reads_raw_and_reported_rows_of_one_session_as_one_session() {
    let temp = tempdir().expect("tempdir");
    let (log_path, reported) = mixed_form_session_journal(temp.path());

    let output = export_log(
        &log_path,
        &["--timeline", "--session-id", MIXED_FORM_SESSION],
    );
    let timeline: Value = serde_json::from_slice(&output.stdout).expect("timeline JSON");
    assert_eq!(timeline["session_id"], reported);
    assert_eq!(timeline["entries"].as_array().map(Vec::len), Some(2));
}

#[test]
fn correlation_does_not_split_raw_and_reported_rows_of_one_session() {
    let temp = tempdir().expect("tempdir");
    let (log_path, _) = mixed_form_session_journal(temp.path());

    let output = export_log(&log_path, &["--correlate"]);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "",
        "one session must not correlate with itself"
    );
}

#[test]
fn correlation_still_rejects_a_blank_logged_session_id() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let detection = |event_id: &str, timestamp: &str, session_id: &str| {
        native_test_event(
            "detection",
            event_id,
            timestamp,
            "critical",
            "opencode",
            session_id,
            &["mcp.test"],
        )
    };
    let row = detection(
        "telltale-00000000-0000-4000-8000-000000000043",
        "2026-05-01T00:00:00.000Z",
        "session-a",
    );
    let mut blank_row = detection(
        "telltale-00000000-0000-4000-8000-000000000044",
        "2026-05-01T00:10:00.000Z",
        "session-b",
    );
    blank_row["session_id"] = Value::String("   ".to_string());
    fs::write(&log_path, format!("{row}\n{blank_row}\n")).expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .arg("--correlate")
        .output()
        .expect("run telltale export");
    assert!(
        !output.status.success(),
        "a blank logged session id must still fail correlation: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn export_time_filters_accept_canonical_millisecond_timestamps() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-000000000004",
            "2026-05-01T00:00:00.000Z",
            "critical",
            "codex",
            "session-a",
            &["mcp.test"],
        )
        .to_string(),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--since", "2026-05-01T00:00:00Z"])
        .args(["--until", "2026-05-01T00:00:00Z"])
        .output()
        .expect("run telltale export with canonical timestamp filters");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("exported json"))
        .collect::<Vec<_>>();

    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["timestamp"], "2026-05-01T00:00:00.000Z");
}

#[test]
fn export_time_filters_accept_offset_rfc3339_inputs() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-000000000005",
            "2026-05-01T10:00:00.000Z",
            "critical",
            "codex",
            "session-a",
            &["mcp.test"],
        )
        .to_string(),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--since", "2026-05-01T12:00:00+02:00"])
        .args(["--until", "2026-05-01T12:00:00+02:00"])
        .output()
        .expect("run telltale export with offset timestamp filters");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("exported json"))
        .collect::<Vec<_>>();

    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["timestamp"], "2026-05-01T10:00:00.000Z");
}

#[test]
fn export_rejects_invalid_time_filters() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let since_output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--since", "not-a-timestamp"])
        .output()
        .expect("run telltale export with invalid since");
    assert!(!since_output.status.success());
    assert!(
        String::from_utf8_lossy(&since_output.stderr)
            .contains("--since requires a valid RFC3339 timestamp")
    );

    let until_output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--until", "still-not-a-timestamp"])
        .output()
        .expect("run telltale export with invalid until");
    assert!(!until_output.status.success());
    assert!(
        String::from_utf8_lossy(&until_output.stderr)
            .contains("--until requires a valid RFC3339 timestamp")
    );
}

#[test]
fn export_rejects_inverted_time_filter_window() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--since", "2026-05-01T00:01:00Z"])
        .args(["--until", "2026-05-01T00:00:00Z"])
        .output()
        .expect("run telltale export with inverted time window");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("--since must be less than or equal to --until")
    );
}

#[test]
fn export_summary_reports_filtered_counts() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        [
            native_test_event(
                "health",
                "telltale-00000000-0000-4000-8000-000000000006",
                "2026-05-01T00:00:00.000Z",
                "informational",
                "codex,opencode",
                "scanner",
                &[],
            )
            .to_string(),
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000007",
                "2026-05-01T00:01:00.000Z",
                "critical",
                "codex",
                "session-a",
                &["mcp.test", "secret.test"],
            )
            .to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--client", "codex", "--format", "summary"])
        .output()
        .expect("run telltale export summary");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("events: 1"));
    assert!(stdout.contains("  detection: 1"));
    assert!(stdout.contains("  critical: 1"));
    assert!(stdout.contains("  codex: 1"));
    assert!(stdout.contains("  mcp.test: 1"));
    assert!(stdout.contains("  secret.test: 1"));
}

#[test]
fn export_summary_terminalizes_noncanonical_client_labels() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let marker = "CONTROLLED_SUMMARY_SECRET";
    let mut event = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000031",
        "2026-05-01T00:00:00.000Z",
        "high",
        "codex",
        "summary-session",
        &["rule.test"],
    );
    event["client"] = Value::String(format!("tenant-{marker}"));
    event["session_id"] = Value::String(format!("session-{marker}"));
    fs::write(&log_path, format!("{event}\n")).expect("write Event 3.0 log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .args(["--format", "summary"])
        .output()
        .expect("run telltale export summary");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("events: 1"));
    assert!(stdout.contains("  rule.test: 1"));
    assert!(
        !stdout.contains(marker),
        "summary emitted a controlled client marker"
    );
}

#[test]
fn historical_jsonl_export_preserves_a_safe_historical_telltale_version() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let historical_version = "0.4.0-rc.1+build.7";
    let mut event = serde_json::to_value(health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 0,
        rule_count: 0,
        threshold_config: telltale_schema::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    }))
    .expect("serialize historical health event");
    event["telltale_version"] = Value::String(historical_version.to_string());
    fs::write(&log_path, format!("{event}\n")).expect("write historical log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .args(["--format", "jsonl"])
        .output()
        .expect("run historical JSONL export");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let exported: Value = serde_json::from_slice(&output.stdout).expect("historical JSONL output");
    assert_eq!(exported["telltale_version"], historical_version);
}

#[test]
fn historical_jsonl_export_replaces_a_credential_bearing_telltale_version() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let credential_version = format!("1.2.3-AKIA{}", "T".repeat(16));
    let mut event = serde_json::to_value(health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 0,
        rule_count: 0,
        threshold_config: telltale_schema::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    }))
    .expect("serialize historical health event");
    event["telltale_version"] = Value::String(credential_version.clone());
    fs::write(&log_path, format!("{event}\n")).expect("write historical log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .args(["--format", "jsonl"])
        .output()
        .expect("run historical JSONL export");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let exported: Value = serde_json::from_slice(&output.stdout).expect("historical JSONL output");
    assert_eq!(
        exported["telltale_version"],
        telltale_schema::event::TELLTALE_VERSION
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&credential_version));
}

#[test]
fn export_timeline_replaces_invalid_evidence_hashes_in_json_and_text() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let marker = "CONTROLLED_TIMELINE_SECRET";
    let canonical_hash = "a".repeat(64);
    let mut event = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000032",
        "2026-05-01T00:00:00.000Z",
        "high",
        "codex",
        "timeline-hash-session",
        &["rule.test"],
    );
    event["evidence"] = serde_json::json!([
        {
            "field": "tool_result",
            "redacted_value": format!("TOKEN={marker}"),
            "hash": marker,
        },
        {
            "field": "arguments",
            "redacted_value": "safe",
            "hash": canonical_hash,
        }
    ]);
    event["response"]["investigation_summary"] = Value::String(format!("TOKEN={marker}"));
    fs::write(&log_path, format!("{event}\n")).expect("write Event 3.0 log");

    let json = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .args(["--timeline", "--session-id", "timeline-hash-session"])
        .output()
        .expect("run telltale export timeline json");
    assert!(
        json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&json.stdout).contains(marker),
        "timeline JSON emitted a controlled marker"
    );
    let timeline: Value = serde_json::from_slice(&json.stdout).expect("timeline JSON");
    assert_eq!(timeline["record_status"], "native");
    assert_eq!(
        timeline["entries"][0]["evidence"][1]["hash"],
        canonical_hash
    );
    assert_eq!(
        timeline["entries"][0]["evidence"][0]["hash"],
        evidence_hash(marker)
    );
    assert!(
        timeline["entries"][0]["evidence"][0]
            .get("redacted_value")
            .is_none()
    );

    let text = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .args([
            "--timeline",
            "--session-id",
            "timeline-hash-session",
            "--format",
            "timeline-text",
        ])
        .output()
        .expect("run telltale export timeline text");
    assert!(text.status.success());
    assert!(
        !String::from_utf8_lossy(&text.stdout).contains(marker),
        "timeline text emitted a controlled marker"
    );
}

#[test]
fn terminalized_identifier_fallbacks_remain_event_schema_valid() {
    let credential = "ghp_abcdefghijklmnop";
    let mut event = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "safe-session".to_string(),
        source_path_hash: "source-hash".to_string(),
        tool_name: None,
        rule_ids: vec!["rule.safe".to_string()],
        categories: vec!["test".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["atomic".to_string()],
        analytic_intents: vec!["alert".to_string()],
        atlas_tags: Vec::new(),
        tags: Vec::new(),
        evidence: Vec::new(),
        risk_contributions: vec![
            RiskContribution::new(
                "rule.safe",
                RiskContributionType::DeterministicRule,
                1,
                "safe rationale",
            )
            .expect("contribution"),
        ],
        event_time: None,
    })
    .expect("safe detection event");
    event.rule_ids = vec![format!("rule.{credential}")];
    event.atlas_tags = vec![format!("atlas:{credential}")];
    event.evidence = vec![Evidence {
        field: "safe_field".to_string(),
        redacted_value: "safe".to_string(),
        hash: None,
        rule_id: Some(format!("rule.{credential}")),
    }];

    let serialized = serde_json::to_value(&event).expect("serialize terminal event");
    let schema: Value =
        serde_json::from_str(include_str!("../../schemas/event.schema.json")).expect("schema");
    let validator = validator_for(&schema).expect("schema validator");
    assert!(
        validator.is_valid(&serialized),
        "terminalized event must remain Event 3.0 schema-valid"
    );
    assert!(
        !serialized.to_string().contains(credential),
        "terminalized event emitted a credential-shaped identifier"
    );
}

#[test]
fn export_elastic_bulk_wraps_canonical_events_without_rewriting_fields() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        [
            native_test_event(
                "health",
                "telltale-00000000-0000-4000-8000-000000000008",
                "2026-05-01T00:00:00.000Z",
                "informational",
                "codex",
                "scanner",
                &[],
            )
            .to_string(),
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000009",
                "2026-05-01T00:01:00.000Z",
                "critical",
                "codex",
                "session-a",
                &["mcp.test"],
            )
            .to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--severity", "critical", "--format", "elastic-bulk"])
        .output()
        .expect("run telltale elastic bulk export");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("elastic bulk json"))
        .collect::<Vec<_>>();

    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["index"]["_index"], "telltale-events");
    assert_eq!(
        lines[0]["index"]["_id"],
        "telltale-00000000-0000-4000-8000-000000000009"
    );
    assert_eq!(lines[1]["event_type"], "detection");
    assert_eq!(
        lines[1]["event_id"],
        "telltale-00000000-0000-4000-8000-000000000009"
    );
    assert_eq!(lines[1]["rule_ids"][0], "mcp.test");
    assert!(lines[1].get("_index").is_none());
    assert!(lines[1].get("index").is_none());
}

/// Every identifier position of an event that names a rule.
fn rule_identifier_positions(event: &Value) -> Vec<Value> {
    let mut found = vec![event["rule_ids"].clone()];
    for (list, field) in [
        ("risk_contributions", "id"),
        ("evidence", "rule_id"),
        ("timeline_anchors", "rule_ids"),
    ] {
        for item in event[list].as_array().into_iter().flatten() {
            found.push(item[field].clone());
        }
    }
    found.push(event["process"]["secondary_rule_ids"].clone());
    found
}

#[test]
fn export_of_a_fixture_scan_stays_schema_valid_and_keeps_rule_identifiers() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let scan = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--emit-session-risk-summary",
            "--no-local-config",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/session_stores"))
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .expect("scan fixtures");
    assert!(
        scan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let native = fs::read_to_string(&log_path)
        .expect("events")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("native event"))
        .collect::<Vec<_>>();
    // The corpus must hold the identifiers this test is about.
    for rule_id in ["credential.api_key.pattern", "credential.cloud_harvest"] {
        assert!(
            native.iter().any(|event| {
                event["event_type"] == "detection"
                    && event["risk_contributions"]
                        .as_array()
                        .is_some_and(|items| items.iter().any(|item| item["id"] == rule_id))
            }),
            "no fixture detection for {rule_id}"
        );
    }
    let validator = event_schema_validator();
    for event in &native {
        assert!(validator.is_valid(event), "native event: {event}");
    }

    for format in ["jsonl", "elastic-bulk"] {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .arg("export")
            .arg("--log-path")
            .arg(&log_path)
            .args(["--format", format])
            .output()
            .expect("export");
        assert!(
            output.status.success(),
            "{format} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let exported = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("exported line"))
            // An Elastic bulk document follows its action line.
            .filter(|line| line.get("index").is_none())
            .collect::<Vec<_>>();
        assert_eq!(exported.len(), native.len(), "{format}");
        for (exported, native) in exported.iter().zip(&native) {
            assert_eq!(exported["event_id"], native["event_id"], "{format}");
            assert!(validator.is_valid(exported), "{format} event: {exported}");
            assert_eq!(
                rule_identifier_positions(exported),
                rule_identifier_positions(native),
                "{format} event: {exported}"
            );
        }
    }
}

#[test]
fn export_preserves_terminal_rule_replacements_on_repeated_readback() {
    let temp = tempdir().expect("tempdir");
    let original = temp.path().join("original.jsonl");
    let exported_path = temp.path().join("exported.jsonl");
    let replacement = "redacted.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut event = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000009",
        "2026-05-01T00:00:00.000Z",
        "low",
        "codex",
        "synthetic-session",
        &["rule.test"],
    );
    event["rule_ids"][0] = replacement.into();
    event["risk_contributions"][0]["id"] = replacement.into();
    let original_bytes = format!("{event}\n");
    fs::write(&original, &original_bytes).expect("original");

    let first = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .env("TEMP", temp.path())
        .env("TMP", temp.path())
        .args(["export", "--format", "jsonl", "--log-path"])
        .arg(&original)
        .output()
        .expect("first export");
    assert!(
        first.status.success(),
        "first export rejected historical replacements"
    );
    fs::write(&exported_path, &first.stdout).expect("first export journal");
    let second = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .env("TEMP", temp.path())
        .env("TMP", temp.path())
        .args(["export", "--format", "jsonl", "--log-path"])
        .arg(&exported_path)
        .output()
        .expect("second export");
    assert!(
        second.status.success(),
        "second export rejected historical replacements"
    );
    assert!(
        second.stdout == first.stdout,
        "export changed on repeated readback"
    );
    let record =
        telltale_schema::event::Event3Record::from_json(&first.stdout).expect("typed export");
    assert_eq!(record.common().risk_score, 20);
    assert!(
        record.common().risk_contributions[0].id() == replacement,
        "export.contribution.id"
    );
    assert!(
        fs::read_to_string(&original).expect("original") == original_bytes,
        "original journal changed"
    );
    let summary = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .args(["export", "--format", "summary", "--log-path"])
        .arg(&original)
        .output()
        .expect("summary export");
    assert!(
        summary.status.success(),
        "summary rejected historical replacements"
    );
    assert!(
        String::from_utf8_lossy(&summary.stdout).contains(replacement),
        "summary changed the historical rule label"
    );
}

#[test]
fn export_correlate_does_not_admit_historical_replacements_as_native_rules() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let replacement = "redacted.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut first = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000041",
        "2026-05-01T00:00:00.000Z",
        "high",
        "codex",
        "synthetic-a",
        &["rule.test"],
    );
    first["rule_ids"][0] = replacement.into();
    first["risk_contributions"][0]["id"] = replacement.into();
    let mut second = first.clone();
    second["event_id"] = "telltale-00000000-0000-4000-8000-000000000042".into();
    second["session_id"] = "synthetic-b".into();
    second["timestamp"] = "2026-05-01T00:20:00.000Z".into();
    second["event_time"] = "2026-05-01T00:20:00Z".into();
    fs::write(&log_path, format!("{first}\n{second}\n")).expect("journal");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .args(["export", "--correlate", "--format", "jsonl", "--log-path"])
        .arg(&log_path)
        .output()
        .expect("correlation export");
    assert!(
        !output.status.success(),
        "replacement admitted as a native correlation rule"
    );
    assert!(
        output.stdout.is_empty(),
        "failed correlation emitted partial output"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains(replacement),
        "correlation error leaked a marker"
    );
    assert!(
        stderr.contains("is not canonical"),
        "correlation did not reject the replacement as a non-native rule id: {stderr}"
    );
}

#[test]
fn export_correlate_emits_cross_session_event() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(
        &log_path,
        [
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000041",
                "2026-05-01T00:00:00.000Z",
                "critical",
                "codex",
                "session-a",
                &["mcp.test"],
            )
            .to_string(),
            native_test_event(
                "detection",
                "telltale-00000000-0000-4000-8000-000000000042",
                "2026-05-01T00:20:00.000Z",
                "high",
                "codex",
                "session-b",
                &["mcp.test", "network.test"],
            )
            .to_string(),
        ]
        .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--correlate")
        .output()
        .expect("run telltale export correlate");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("exported json"))
        .collect::<Vec<_>>();

    assert_eq!(lines.len(), 1);
    let schema: Value =
        serde_json::from_str(include_str!("../../schemas/event.schema.json")).expect("schema json");
    let validator = validator_for(&schema).expect("schema validator");
    assert!(
        validator.is_valid(&lines[0]),
        "correlation event failed schema validation"
    );
    assert_eq!(lines[0]["event_type"], "correlation");
    assert_eq!(lines[0]["client"], "codex");
    assert_eq!(lines[0]["session_id"], "correlation");
    assert_eq!(lines[0]["rule_ids"][0], "mcp.test");
    assert_eq!(lines[0]["categories"][0], "cross_session_correlation");
    assert_eq!(lines[0]["risk_score"], 90);
    assert_eq!(
        lines[0]["evidence"]
            .as_array()
            .expect("evidence array")
            .iter()
            .filter(|item| item["field"] == "related_detection")
            .count(),
        2
    );
}

#[test]
fn export_timeline_keeps_operational_warnings_out_of_risk_bands() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let warning = native_test_event(
        "operational_alert",
        "telltale-00000000-0000-4000-8000-000000000001",
        "2026-05-01T00:00:00.000Z",
        "warning",
        "scanner",
        "scanner",
        &[],
    );
    fs::write(&log_path, format!("{warning}\n")).expect("write warning-only log");

    for format in ["jsonl", "timeline-text"] {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["export", "--log-path"])
            .arg(&log_path)
            .args(["--timeline", "--session-id", "scanner", "--format", format])
            .output()
            .expect("export warning-only timeline");
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if format == "jsonl" {
            let timeline: Value = serde_json::from_slice(&output.stdout).expect("timeline JSON");
            assert_eq!(timeline["record_status"], "native");
            assert_eq!(timeline["max_severity"], "warning");
            assert_eq!(timeline["entries"][0]["severity"], "warning");
            assert_eq!(timeline["detection_count"], 0);
            assert_eq!(timeline["risk_summary"]["risky_action_count"], 0);
            assert_eq!(timeline["risk_summary"]["max_severity"], "informational");
        } else {
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(text.contains("Max severity: warning"));
            assert!(text.contains("warning operational_alert"));
            assert!(text.contains("risky_actions=0 max_severity=informational"));
        }
    }
}

#[test]
fn export_timeline_warning_survives_informational_activity_in_either_order() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let mut activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000003",
        "2026-05-01T00:01:00.000Z",
        "informational",
        "codex",
        "scanner",
        &[],
    );
    activity["client"] = Value::String("scanner".to_string());
    activity["session_id"] = Value::String("scanner".to_string());
    let mut failures = Vec::new();
    for warning_time in ["2026-05-01T00:00:00.000Z", "2026-05-01T00:02:00.000Z"] {
        let warning = native_test_event(
            "operational_alert",
            "telltale-00000000-0000-4000-8000-000000000004",
            warning_time,
            "warning",
            "scanner",
            "scanner",
            &[],
        );
        fs::write(&log_path, format!("{warning}\n{activity}\n"))
            .expect("write warning and activity log");
        for format in ["jsonl", "timeline-text"] {
            let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
                .args(["export", "--log-path"])
                .arg(&log_path)
                .args(["--timeline", "--session-id", "scanner", "--format", format])
                .output()
                .expect("export warning and activity timeline");
            assert!(
                output.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).expect("timeline UTF-8");
            let retains_warning = if format == "jsonl" {
                let timeline: Value = serde_json::from_str(&stdout).expect("timeline JSON");
                assert_eq!(timeline["entry_count"], 2);
                assert_eq!(timeline["detection_count"], 0);
                assert_eq!(timeline["record_status"], "native");
                assert_eq!(timeline["risk_summary"]["max_severity"], "informational");
                timeline["max_severity"] == "warning"
            } else {
                assert!(stdout.contains("warning operational_alert"));
                assert!(stdout.contains("informational activity"));
                assert!(stdout.contains("risky_actions=0 max_severity=informational"));
                stdout.contains("Max severity: warning")
            };
            if !retains_warning {
                failures.push(format!("{warning_time} {format}: {stdout}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn export_timeline_warning_does_not_outrank_detection_risk_bands() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    for severity in ["low", "medium", "high", "critical"] {
        let mut detection = native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-000000000002",
            "2026-05-01T00:01:00.000Z",
            severity,
            "codex",
            "scanner",
            &["rule.test"],
        );
        detection["client"] = Value::String("scanner".to_string());
        detection["session_id"] = Value::String("scanner".to_string());
        for warning_time in ["2026-05-01T00:00:00.000Z", "2026-05-01T00:02:00.000Z"] {
            let warning = native_test_event(
                "operational_alert",
                "telltale-00000000-0000-4000-8000-000000000005",
                warning_time,
                "warning",
                "scanner",
                "scanner",
                &[],
            );
            fs::write(&log_path, format!("{warning}\n{detection}\n"))
                .expect("write warning and detection log");
            let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
                .args(["export", "--log-path"])
                .arg(&log_path)
                .args(["--timeline", "--session-id", "scanner"])
                .output()
                .expect("export warning/detection timeline");
            assert!(
                output.status.success(),
                "{severity}, {warning_time}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let timeline: Value = serde_json::from_slice(&output.stdout).expect("timeline JSON");
            assert_eq!(timeline["record_status"], "native");
            assert_eq!(timeline["entry_count"], 2);
            assert_eq!(timeline["detection_count"], 1);
            assert_eq!(timeline["max_severity"], severity);
            assert_eq!(timeline["risk_summary"]["max_severity"], severity);
            assert_eq!(timeline["risk_summary"]["risky_action_count"], 1);
            assert!(
                timeline["entries"]
                    .as_array()
                    .expect("timeline entries")
                    .iter()
                    .any(|entry| entry["severity"] == "warning")
            );
        }
    }
}

#[test]
fn export_timeline_produces_redacted_session_timeline() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let mut activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000051",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "session-a",
        &[],
    );
    activity["agent"] = Value::String("codex".to_string());
    activity["model"] = Value::String("gpt-5".to_string());
    activity["provider"] = Value::String("openai".to_string());
    activity["evidence"] = serde_json::json!([{
        "field": "record_counts",
        "redacted_value": "{\"tool_call\":2,\"tool_result\":1,\"user_message\":1}",
        "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }]);
    let mut critical = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000052",
        "2026-05-01T00:01:00.000Z",
        "critical",
        "codex",
        "session-a",
        &["mcp.tool_metadata.prompt_injection"],
    );
    critical["tool_name"] = Value::String("shell".to_string());
    critical["categories"] = serde_json::json!(["mcp_prompt_injection"]);
    critical["evidence"] = serde_json::json!([{
        "field": "tool_result",
        "redacted_value": "TOKEN=timeline-redaction-canary",
        "hash": "sha256:abc123",
        "rule_id": "mcp.tool_metadata.prompt_injection"
    }]);
    let mut high = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000053",
        "2026-05-01T00:00:30.000Z",
        "high",
        "codex",
        "session-a",
        &["network.controlled_test_domain.darkroast"],
    );
    high["categories"] = serde_json::json!(["exfiltration"]);
    let other_session = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000054",
        "2026-05-01T00:02:00.000Z",
        "medium",
        "opencode",
        "session-b",
        &["secret.test"],
    );
    let same_session_other_client = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000055",
        "2026-05-01T00:00:45.000Z",
        "medium",
        "opencode",
        "session-a",
        &["secret.test"],
    );
    fs::write(
        &log_path,
        [
            activity,
            high,
            other_session,
            same_session_other_client,
            critical,
        ]
        .into_iter()
        .map(|event| event.to_string())
        .collect::<Vec<_>>()
        .join("\n"),
    )
    .expect("write log");

    // Ambiguous cross-client session ids require --client disambiguation.
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "session-a"])
        .output()
        .expect("run telltale export timeline");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--timeline resolved 2 sessions for session_id 'session-a'; add --client to disambiguate"),
        "expected ambiguity error, got: {stderr}"
    );

    // Adding --client selects a single timeline.
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "session-a"])
        .args(["--client", "codex"])
        .output()
        .expect("run telltale export timeline with client filter");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("timeline json"))
        .collect();

    assert_eq!(lines.len(), 1, "expected one selected timeline");
    let codex_timeline = &lines[0];

    // Timeline metadata.
    assert_eq!(codex_timeline["event_type"], "timeline");
    assert_eq!(codex_timeline["session_id"], "session-a");
    assert_eq!(codex_timeline["client"], "codex");
    assert_eq!(codex_timeline["agent"], "codex");
    assert_eq!(codex_timeline["model"], "gpt-5");
    assert_eq!(codex_timeline["provider"], "openai");
    assert_eq!(codex_timeline["entry_count"], 3);
    assert_eq!(codex_timeline["detection_count"], 2);
    assert_eq!(codex_timeline["max_severity"], "critical");
    assert_eq!(codex_timeline["has_triage"], false);
    assert_eq!(codex_timeline["record_status"], "native");
    assert_eq!(codex_timeline["risk_summary"]["tool_call_count"], 2);
    assert_eq!(codex_timeline["risk_summary"]["risky_action_count"], 2);
    assert_eq!(codex_timeline["risk_summary"]["max_severity"], "critical");
    assert_eq!(codex_timeline["risk_summary"]["triage_ran"], false);
    assert!(
        codex_timeline["risk_summary"]["top_rule_ids"]
            .as_array()
            .expect("top rule ids")
            .contains(&Value::String(
                "mcp.tool_metadata.prompt_injection".to_string()
            ))
    );
    assert!(
        codex_timeline["risk_summary"]["top_rule_ids"]
            .as_array()
            .expect("top rule ids")
            .contains(&Value::String(
                "network.controlled_test_domain.darkroast".to_string()
            ))
    );
    assert!(
        codex_timeline["risk_summary"]["top_categories"]
            .as_array()
            .expect("top categories")
            .contains(&Value::String("mcp_prompt_injection".to_string()))
    );
    assert!(
        codex_timeline["risk_summary"]["top_categories"]
            .as_array()
            .expect("top categories")
            .contains(&Value::String("exfiltration".to_string()))
    );
    // Entries sorted by timestamp.
    let entries = codex_timeline["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["timestamp"], "2026-05-01T00:00:00.000Z");
    assert_eq!(entries[0]["event_type"], "activity");
    assert_eq!(entries[1]["timestamp"], "2026-05-01T00:00:30.000Z");
    assert_eq!(entries[1]["event_type"], "detection");
    assert_eq!(entries[1]["severity"], "high");
    assert_eq!(entries[2]["timestamp"], "2026-05-01T00:01:00.000Z");
    assert_eq!(entries[2]["event_type"], "detection");
    assert_eq!(entries[2]["severity"], "critical");
    assert_eq!(entries[2]["tool_name"], "shell");

    // Evidence is redacted: field + hash only, no redacted_value.
    let evidence = entries[2]["evidence"].as_array().expect("evidence");
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0]["field"], "tool_result");
    assert_eq!(evidence[0]["hash"], evidence_hash("sha256:abc123"));
    assert!(
        evidence[0].get("redacted_value").is_none(),
        "redacted_value should not appear in timeline"
    );

    assert!(entries[2].get("triage").is_none());
    assert!(!stdout.contains("timeline-redaction-canary"));
    assert_eq!(
        entries[2]["response"]["recommended_action"],
        "investigate_immediately"
    );

    // Rule ids are preserved.
    assert_eq!(
        entries[2]["rule_ids"][0],
        "mcp.tool_metadata.prompt_injection"
    );
}

#[test]
fn export_timeline_requires_session_id() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .output()
        .expect("run telltale export timeline");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--timeline requires --session-id"));
}

#[test]
fn export_timeline_text_requires_timeline() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .args(["--format", "timeline-text"])
        .output()
        .expect("run telltale export timeline text without timeline");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--format timeline-text requires --timeline"));
}

#[test]
fn export_timeline_rejects_multiple_session_ids() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "session-a"])
        .args(["--session-id", "session-b"])
        .output()
        .expect("run telltale export timeline with multiple session ids");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--timeline requires exactly one --session-id"));
}

#[test]
fn export_timeline_rejects_summary_format() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "timeline-summary-session"])
        .args(["--format", "summary"])
        .output()
        .expect("run telltale export timeline summary");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--format summary does not support --timeline"));
}

#[test]
fn native_schema_is_closed() {
    let native_schema: Value =
        serde_json::from_str(include_str!("../../schemas/event.schema.json")).expect("schema");
    let native_validator = validator_for(&native_schema).expect("native validator");

    let native_activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000010",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "session",
        &[],
    );
    assert!(native_validator.is_valid(&native_activity));

    for (index, (event_type, severity, rule_ids)) in [
        ("activity", "informational", &[][..]),
        ("detection", "high", &["rule.test"][..]),
        ("session_risk_summary", "medium", &["rule.test"][..]),
        ("health", "informational", &[][..]),
        ("scanner_error", "informational", &[][..]),
        ("operational_alert", "warning", &[][..]),
        ("process_chain", "low", &["rule.test"][..]),
        ("correlation", "high", &["rule.test"][..]),
    ]
    .into_iter()
    .enumerate()
    {
        let event = native_test_event(
            event_type,
            &format!("telltale-00000000-0000-4000-8000-0000000000{index:02}"),
            "2026-05-01T00:00:00.000Z",
            severity,
            "codex",
            "session",
            rule_ids,
        );
        assert!(
            native_validator.is_valid(&event),
            "native {event_type} fixture should validate: {event}"
        );
    }

    let mut forbidden_triage = native_activity.clone();
    forbidden_triage["triage"] = serde_json::json!({"verdict": "pending"});
    assert!(!native_validator.is_valid(&forbidden_triage));

    let mut activity_with_process = native_activity.clone();
    activity_with_process["process"] = serde_json::json!({
        "source_process_name": "parent",
        "target_process_name": "child",
        "source_process_inferred": true,
        "rule_name": "synthetic",
        "dedup_key": "synthetic",
        "suppression_window_seconds": 0,
        "rule_severity": "low"
    });
    assert!(!native_validator.is_valid(&activity_with_process));

    let mut activity_with_health_field = native_activity.clone();
    activity_with_health_field["component"] = serde_json::json!("scanner");
    assert!(!native_validator.is_valid(&activity_with_health_field));

    let mut nullable_native_optional = native_activity.clone();
    nullable_native_optional["agent"] = serde_json::Value::Null;
    assert!(!native_validator.is_valid(&nullable_native_optional));

    let mut unknown_property = native_activity.clone();
    unknown_property["future_field"] = serde_json::json!(true);
    assert!(!native_validator.is_valid(&unknown_property));

    let install_inventory = serde_json::to_value(
        install_inventory_event(vec![telltale_schema::event::Evidence {
            field: "install_inventory_summary".to_string(),
            redacted_value: "agents=0; installed=0; partial=0; absent=0".to_string(),
            hash: Some("0".repeat(64)),
            rule_id: None,
        }])
        .expect("install inventory event"),
    )
    .expect("serialize install inventory event");
    assert!(native_validator.is_valid(&install_inventory));

    let mut install_with_source_hash = install_inventory.clone();
    install_with_source_hash["source_path_hash"] = serde_json::json!("not-emitted");
    assert!(!native_validator.is_valid(&install_with_source_hash));

    let mut suppressed = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "suppressed-session".to_string(),
        source_path_hash: "synthetic-source-hash".to_string(),
        tool_name: Some("shell".to_string()),
        rule_ids: vec!["rule.suppressed".to_string()],
        categories: vec!["synthetic".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["atomic".to_string()],
        analytic_intents: vec!["alert".to_string()],
        atlas_tags: Vec::new(),
        tags: vec!["synthetic".to_string()],
        evidence: vec![telltale_schema::event::Evidence {
            field: "synthetic".to_string(),
            redacted_value: "fixture".to_string(),
            hash: None,
            rule_id: Some("rule.suppressed".to_string()),
        }],
        risk_contributions: Vec::new(),
        event_time: Some("2026-05-01T00:00:00Z".to_string()),
    })
    .expect("suppressed detection");
    suppressed.timeline_anchors = vec![telltale_schema::event::TimelineAnchor {
        entry_index: 4,
        rule_ids: vec!["rule.suppressed".to_string()],
        categories: vec!["synthetic".to_string()],
        evidence_fields: vec!["synthetic".to_string()],
    }];
    suppress_detection(
        &mut suppressed,
        &SuppressionMatch {
            names: vec!["synthetic-suppression".to_string()],
        },
    );
    let suppressed = serde_json::to_value(suppressed).expect("serialize suppressed detection");
    assert!(native_validator.is_valid(&suppressed), "{suppressed}");
    assert!(suppressed["timeline_anchors"].is_null());
    assert!(suppressed.get("response").is_none());

    let mut legacy_id = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000011",
        "2026-05-01T00:00:00.000Z",
        "critical",
        "codex",
        "session",
        &["rule.valid"],
    );
    legacy_id["event_id"] = serde_json::json!("fixture-legacy");
    assert!(!native_validator.is_valid(&legacy_id));

    for version in ["1.0", "2.0"] {
        let mut obsolete = native_activity.clone();
        obsolete["schema_version"] = serde_json::json!(version);
        assert!(
            !native_validator.is_valid(&obsolete),
            "Event {version} must not validate as current Event 3.0"
        );
    }
}

#[test]
fn export_rejects_schema_two_before_native_accounting() {
    for (canary, body) in [
        (
            "overflow-schema-canary",
            serde_json::json!({
                "schema_version": "2.0",
                "event_id": "overflow-schema-canary",
                "event_type": "detection",
                "timestamp": "2026-05-01T00:00:00Z",
                "severity": "critical",
                "risk_score": 18446744073709551615_u64,
                "client": "codex",
                "session_id": "overflow-schema-canary",
                "risk_contributions": [
                    {"id": "rule.max", "type": "deterministic_rule", "points": 18446744073709551615_u64, "rationale": "max"},
                    {"id": "rule.one", "type": "deterministic_rule", "points": 1, "rationale": "one"}
                ]
            }),
        ),
        (
            "scope-schema-canary",
            serde_json::json!({
                "schema_version": "2.0",
                "event_id": "scope-schema-canary",
                "event_type": "detection",
                "timestamp": "2026-05-01T00:00:00Z",
                "severity": "low",
                "risk_score": 1,
                "client": "codex",
                "session_id": "scope-schema-canary",
                "risk_contributions": [
                    {"id": "rule.missing", "type": "deterministic_rule", "points": 1, "rationale": "missing rule link"}
                ]
            }),
        ),
        (
            "rule-schema-canary",
            serde_json::json!({
                "schema_version": "2.0",
                "event_id": "rule-schema-canary",
                "event_type": "detection",
                "timestamp": "2026-05-01T00:00:00Z",
                "severity": "informational",
                "risk_score": 0,
                "client": "codex",
                "session_id": "rule-schema-canary",
                "rule_ids": ["rule"],
                "risk_contributions": []
            }),
        ),
    ] {
        let temp = tempdir().expect("tempdir");
        let log_path = temp.path().join("telltale-events.jsonl");
        fs::write(&log_path, format!("{body}\n")).expect("write obsolete event");
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["export", "--log-path"])
            .arg(&log_path)
            .output()
            .expect("run export");
        assert_obsolete_schema_rejected(&output, canary);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("overflowed u64"), "{stderr}");
        assert!(!stderr.contains("missing from rule_ids"), "{stderr}");
    }
}

#[test]
fn export_rejects_event3_accounting_after_schema_validation() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let mut overflow = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000061",
        "2026-05-01T00:00:00.000Z",
        "critical",
        "codex",
        "overflow-session",
        &["rule.max", "rule.one"],
    );
    overflow["risk_score"] = serde_json::json!(18446744073709551615_u64);
    overflow["risk_contributions"] = serde_json::json!([
        {"id": "rule.max", "type": "deterministic_rule", "points": 18446744073709551615_u64, "rationale": "max"},
        {"id": "rule.one", "type": "deterministic_rule", "points": 1, "rationale": "one"}
    ]);
    fs::write(&log_path, format!("{overflow}\n")).expect("write overflow event");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .output()
        .expect("run export");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("overflowed u64"), "{stderr}");
    assert!(!stderr.contains("jsonschema"), "{stderr}");

    let mut missing_rule = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000062",
        "2026-05-01T00:00:00.000Z",
        "low",
        "codex",
        "invalid-scope-session",
        &["rule.present"],
    );
    missing_rule["risk_score"] = serde_json::json!(1);
    missing_rule["risk_contributions"] = serde_json::json!([
        {"id": "rule.missing", "type": "deterministic_rule", "points": 1, "rationale": "missing rule link"}
    ]);
    fs::write(&log_path, format!("{missing_rule}\n")).expect("write scope event");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .output()
        .expect("run export");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing from rule_ids"), "{stderr}");
    assert!(!stderr.contains("jsonschema"), "{stderr}");

    let mut invalid_rule = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000063",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "invalid-rule-session",
        &["rule.test"],
    );
    invalid_rule["rule_ids"] = serde_json::json!(["rule-id-canary"]);
    fs::write(&log_path, format!("{invalid_rule}\n")).expect("write invalid rule event");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .output()
        .expect("run export");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("historical_schema_violation"), "{stderr}");
    assert!(!stderr.contains("rule-id-canary"), "{stderr}");
    assert!(!stderr.contains("jsonschema"), "{stderr}");
}

#[test]
fn export_jsonl_and_elastic_redact_unsafe_sessions_and_evidence() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let note_marker = "TT_PRIVACY_EXPORT_NOTE_25";
    let sessions = [
        "TOKEN=TT_PRIVACY_EXPORT_SESSION_ASSIGNMENT_25",
        "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz12",
        "https://user:TT_PRIVACY_EXPORT_SESSION_URL_25@session.example.invalid",
    ];
    let source_path_hash = "a".repeat(64);
    let evidence_hash_value = "b".repeat(64);
    let events = sessions
        .iter()
        .enumerate()
        .map(|(index, session)| {
            let mut event = native_test_event(
                "detection",
                &format!("telltale-00000000-0000-4000-8000-00000000007{index}"),
                "2026-05-01T00:00:00.000Z",
                "high",
                "codex",
                session,
                &["secret.env.read"],
            );
            event["source_path_hash"] = Value::String(source_path_hash.clone());
            event["evidence"] = serde_json::json!([{
                "field": "arguments",
                "redacted_value": format!("TOKEN={note_marker}"),
                "hash": evidence_hash_value,
            }]);
            event["response"]["investigation_summary"] =
                Value::String(format!("TOKEN={note_marker}"));
            event
        })
        .collect::<Vec<_>>();
    fs::write(
        &log_path,
        events
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write Event 3.0 events");

    for format in [None, Some("elastic-bulk")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command.args(["export", "--log-path"]).arg(&log_path);
        if let Some(format) = format {
            command.args(["--format", format]);
        }
        let output = command.output().expect("run historical export");
        assert!(
            output.status.success(),
            "historical {format:?} export failed without exposing controlled input"
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for marker in sessions.iter().copied().chain(std::iter::once(note_marker)) {
            assert!(
                !text.contains(marker),
                "export retained a controlled marker"
            );
        }
        if format.is_none() {
            let exported = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("JSONL"))
                .collect::<Vec<_>>();
            assert_eq!(exported.len(), sessions.len());
            for event in exported {
                assert!(
                    event["session_id"]
                        .as_str()
                        .is_some_and(|value| value.starts_with("[session:"))
                );
                assert_eq!(event["rule_ids"][0], "secret.env.read");
                assert_eq!(event["source_path_hash"], source_path_hash);
                assert_eq!(event["evidence"][0]["hash"], evidence_hash_value);
                assert_eq!(
                    event["response"]["response_playbook"],
                    "telltale-playbook-credential-access"
                );
                assert!(
                    event["evidence"][0]["redacted_value"]
                        .as_str()
                        .is_some_and(|value| value.contains("[redacted-secret]"))
                );
                assert!(
                    event["response"]["investigation_summary"]
                        .as_str()
                        .is_some_and(|value| value.contains("[redacted-secret]"))
                );
                assert!(event.get("unknown_extension").is_none());
            }
        } else {
            let lines = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("elastic bulk JSON"))
                .collect::<Vec<_>>();
            assert_eq!(lines.len(), sessions.len() * 2);
            for pair in lines.as_chunks::<2>().0 {
                assert_eq!(pair[0]["index"]["_index"], "telltale-events");
                assert!(pair[1].get("index").is_none());
                assert!(
                    pair[1]["session_id"]
                        .as_str()
                        .is_some_and(|value| value.starts_with("[session:"))
                );
                assert_eq!(pair[1]["rule_ids"][0], "secret.env.read");
                assert_eq!(pair[1]["source_path_hash"], source_path_hash);
                assert_eq!(pair[1]["evidence"][0]["hash"], evidence_hash_value);
                assert_eq!(
                    pair[1]["response"]["response_playbook"],
                    "telltale-playbook-credential-access"
                );
            }
        }
    }
}

#[test]
fn export_jsonl_and_elastic_hide_sensitive_filesystem_url_paths() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let marker = "TT_PRIVACY_EXPORT_URL_PATH_USER_25";
    let authority_marker = "TT_PRIVACY_EXPORT_URL_AUTHORITY_25";
    let mut event = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000081",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "safe-session",
        &[],
    );
    event["evidence"] = serde_json::json!([
        {
            "field": "url",
            "redacted_value": format!("https://example.invalid/home/{marker}/.ssh/id_rsa")
        },
        {
            "field": "path",
            "redacted_value": format!("file:///Users/{marker}/%2Essh/id%5Fed25519")
        },
        {
            "field": "url",
            "redacted_value": format!("https://example.invalid%2Fhome%2F{authority_marker}%2F.ssh%2Fid_rsa")
        }
    ]);
    fs::write(&log_path, format!("{event}\n")).expect("write Event 3.0 URL-path event");

    for format in [None, Some("elastic-bulk")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command.args(["export", "--log-path"]).arg(&log_path);
        if let Some(format) = format {
            command.args(["--format", format]);
        }
        let output = command.output().expect("historical export");
        assert!(output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(marker));
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(authority_marker),
            "historical export retained a malformed URL authority marker"
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("[sensitive-path]"));
        assert!(String::from_utf8_lossy(&output.stdout).contains("[redacted-url]"));
    }
}

#[test]
fn export_jsonl_and_elastic_redact_nested_encoded_urls() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let marker = "TT_PRIVACY_NESTED_BOUNDARY_25";
    let query = format!("https://outer.invalid/?next=https%3A%2F%2Finner.invalid%252F{marker}");
    let path = format!("https://outer.invalid/redirect/https%3A%2F%2Finner.invalid%252F{marker}");
    let fragment =
        format!("https://outer.invalid/#next=https%3A%2F%2Finner.invalid%2523token%253D{marker}");
    let mut event = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000082",
        "2026-05-01T00:00:00.000Z",
        "high",
        "codex",
        "nested-url-session",
        &["rule.test"],
    );
    event["response"]["investigation_summary"] = Value::String(query);
    event["evidence"] = serde_json::json!([
        {"field": "url", "redacted_value": path},
        {"field": "url", "redacted_value": fragment}
    ]);
    fs::write(&log_path, format!("{event}\n")).expect("write Event 3.0 nested URL event");

    let mut first_jsonl: Option<String> = None;
    for format in [None, Some("elastic-bulk")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command.args(["export", "--log-path"]).arg(&log_path);
        if let Some(format) = format {
            command.args(["--format", format]);
        }
        let output = command.output().expect("historical nested URL export");
        assert!(
            output.status.success(),
            "historical nested URL export failed"
        );
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(!stdout.contains(marker));
        assert!(!stdout.contains("https%3A%2F%2Finner.invalid"));
        assert!(stdout.contains("[redacted-url]"));
        if format.is_none() {
            first_jsonl = Some(stdout);
        }
    }

    let first_jsonl = first_jsonl.expect("JSONL output");
    let first_event: Value = serde_json::from_str(first_jsonl.lines().next().expect("JSONL line"))
        .expect("nested URL JSONL event");
    assert_eq!(
        first_event["response"]["investigation_summary"],
        "https://outer.invalid/?next=[redacted-url]"
    );
    assert!(
        first_event["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .all(|item| item["redacted_value"]
                .as_str()
                .is_some_and(|value| value.contains("[redacted-url]")))
    );
}

#[test]
fn export_rejects_obsolete_records_before_correlation() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let canary = "obsolete-correlation-canary";
    fs::write(
        &log_path,
        format!(
            "{}\n{}\n",
            obsolete_schema_record("1.0", canary),
            obsolete_schema_record("2.0", canary)
        ),
    )
    .expect("write obsolete events");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["export", "--log-path"])
        .arg(&log_path)
        .arg("--correlate")
        .output()
        .expect("run correlation export");
    assert_obsolete_schema_rejected(&output, canary);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("rule id rule is not canonical"));
}

#[test]
fn export_timeline_rejects_elastic_bulk_format() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "timeline-elastic-session"])
        .args(["--format", "elastic-bulk"])
        .output()
        .expect("run telltale export timeline elastic bulk");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--format elastic-bulk does not support --timeline"));
}

#[test]
fn export_timeline_rejects_correlate() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    fs::write(&log_path, "").expect("write empty log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "timeline-correlate-session"])
        .arg("--correlate")
        .output()
        .expect("run telltale export timeline correlate");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--correlate does not support --timeline"));
}

#[test]
fn export_timeline_text_produces_human_readable_session_timeline() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let mut activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000091",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "text-session",
        &[],
    );
    activity["agent"] = Value::String("codex".to_string());
    activity["model"] = Value::String("gpt-5".to_string());
    activity["provider"] = Value::String("openai".to_string());
    activity["evidence"] = serde_json::json!([{
        "field": "record_counts",
        "redacted_value": "{\"tool_call\":1,\"tool_result\":1,\"user_message\":1}",
        "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }]);
    let mut detection = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-000000000092",
        "2026-05-01T00:00:30.000Z",
        "critical",
        "codex",
        "text-session",
        &["mcp.tool_metadata.prompt_injection"],
    );
    detection["tool_name"] = Value::String("shell".to_string());
    detection["categories"] = serde_json::json!(["mcp_prompt_injection"]);
    detection["evidence"] = serde_json::json!([{
        "field": "tool_result",
        "redacted_value": "safe",
        "hash": "sha256:abc123",
        "rule_id": "mcp.tool_metadata.prompt_injection"
    }]);
    fs::write(
        &log_path,
        [activity, detection]
            .into_iter()
            .map(|event| event.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write log");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("export")
        .arg("--log-path")
        .arg(&log_path)
        .arg("--timeline")
        .args(["--session-id", "text-session"])
        .args(["--format", "timeline-text"])
        .output()
        .expect("run telltale export timeline text");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Timeline text-session (codex)"));
    assert!(stdout.contains("Agent: codex | Model: gpt-5 | Provider: openai"));
    assert!(stdout.contains("Entries: 2 | Detections: 1 | Max severity: critical | Triage: no"));
    assert!(
        stdout.contains("Risk: tool_calls=1 risky_actions=1 max_severity=critical triage_ran=no")
    );
    assert!(stdout.contains("[0] 2026-05-01T00:00:00.000Z informational activity"));
    assert!(stdout.contains("[1] 2026-05-01T00:00:30.000Z critical detection tool=shell"));
    assert!(stdout.contains("Rules: mcp.tool_metadata.prompt_injection"));
    assert!(stdout.contains("Categories: mcp_prompt_injection"));
    assert!(stdout.contains(&format!(
        "Evidence: tool_result hash={}",
        evidence_hash("sha256:abc123")
    )));
    assert!(!stdout.contains("Triage: malicious"));
    assert!(stdout.contains("Recommended action: investigate_immediately"));
    assert!(stdout.contains("Playbook: telltale-playbook-mcp-prompt-injection"));
    assert!(stdout.contains("critical Telltale detection matched"));
    assert!(!stdout.contains("\"event_type\""));
}

fn filter_characterization_journal(dir: &std::path::Path) -> std::path::PathBuf {
    let log_path = dir.join("telltale-events.jsonl");
    let events = [
        native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-0000000000a1",
            "2026-05-01T00:00:00.000Z",
            "critical",
            "codex",
            "session-a",
            &["mcp.test", "secret.test"],
        ),
        native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-0000000000a2",
            "2026-05-01T00:10:00.000Z",
            "high",
            "opencode",
            "session-b",
            &["secret.test"],
        ),
        native_test_event(
            "activity",
            "telltale-00000000-0000-4000-8000-0000000000a3",
            "2026-05-01T00:20:00.000Z",
            "informational",
            "codex",
            "session-a",
            &[],
        ),
        native_test_event(
            "detection",
            "telltale-00000000-0000-4000-8000-0000000000a4",
            "2026-05-01T00:30:00.000Z",
            "medium",
            "codex",
            "session-c",
            &["other.rule"],
        ),
    ];
    let body = events
        .iter()
        .map(|event| format!("{event}\n"))
        .collect::<String>();
    fs::write(&log_path, body).expect("write log");
    log_path
}

#[test]
fn export_each_filter_selects_an_exact_ordered_event_set() {
    let temp = tempdir().expect("tempdir");
    let log_path = filter_characterization_journal(temp.path());
    let id = |suffix: &str| format!("telltale-00000000-0000-4000-8000-0000000000{suffix}");
    let cases: &[(&[&str], &[&str])] = &[
        (&[], &["a1", "a2", "a3", "a4"]),
        (&["--severity", "HIGH"], &["a2"]),
        (
            &["--severity", "medium", "--severity", "Critical"],
            &["a1", "a4"],
        ),
        (&["--severity", "warning"], &[]),
        (&["--client", "codex"], &["a1", "a3", "a4"]),
        (&["--client", "Codex"], &[]),
        (&["--session-id", "session-a"], &["a1", "a3"]),
        (&["--session-id", "session-z"], &[]),
        (&["--rule-id", "secret.test"], &["a1", "a2"]),
        (&["--rule-id", "mcp.test"], &["a1"]),
        (&["--rule-id", "secret"], &[]),
        (&["--since", "2026-05-01T00:10:00Z"], &["a2", "a3", "a4"]),
        (&["--until", "2026-05-01T00:10:00Z"], &["a1", "a2"]),
        (
            &[
                "--since",
                "2026-05-01T00:20:00Z",
                "--until",
                "2026-05-01T00:20:00Z",
            ],
            &["a3"],
        ),
        (&["--client", "codex", "--rule-id", "other.rule"], &["a4"]),
    ];
    for (args, expected) in cases {
        let output = export_log(&log_path, args);
        let event_ids = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).expect("exported json")["event_id"]
                    .as_str()
                    .expect("event id")
                    .to_string()
            })
            .collect::<Vec<_>>();
        let expected = expected.iter().map(|suffix| id(suffix)).collect::<Vec<_>>();
        assert_eq!(event_ids, expected, "args {args:?}");
    }

    let summary = export_log(&log_path, &["--client", "codex", "--format", "summary"]);
    assert_eq!(
        String::from_utf8_lossy(&summary.stdout),
        "events: 3\n\
         event_types:\n  activity: 1\n  detection: 2\n\
         severities:\n  critical: 1\n  informational: 1\n  medium: 1\n\
         clients:\n  codex: 3\n\
         rule_ids:\n  mcp.test: 1\n  other.rule: 1\n  secret.test: 1\n"
    );
    let empty = export_log(&log_path, &["--client", "nobody", "--format", "summary"]);
    assert_eq!(
        String::from_utf8_lossy(&empty.stdout),
        "events: 0\nevent_types:\n  none: 0\nseverities:\n  none: 0\nclients:\n  none: 0\nrule_ids:\n  none: 0\n"
    );
}

#[test]
fn export_rejects_a_schema_invalid_line_after_a_valid_prefix_in_every_mode() {
    let temp = tempdir().expect("tempdir");
    let valid = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-0000000000b1",
        "2026-05-01T00:00:00.000Z",
        "critical",
        "codex",
        "session-a",
        &["mcp.test"],
    );
    let mut missing_client = valid.clone();
    missing_client["event_id"] =
        Value::String("telltale-00000000-0000-4000-8000-0000000000b2".into());
    missing_client
        .as_object_mut()
        .expect("object")
        .remove("client");
    let mut wrong_type = missing_client.clone();
    wrong_type["client"] = Value::from(7);
    let mut extra_field = valid.clone();
    extra_field["event_id"] = Value::String("telltale-00000000-0000-4000-8000-0000000000b2".into());
    extra_field["unexpected"] = Value::String("x".into());
    let mut wrong_severity = extra_field.clone();
    wrong_severity
        .as_object_mut()
        .expect("object")
        .remove("unexpected");
    wrong_severity["severity"] = Value::String("warning".into());

    for (label, invalid) in [
        ("missing client", missing_client),
        ("non-string client", wrong_type),
        ("extra field", extra_field),
        ("detection warning severity", wrong_severity),
    ] {
        let log_path = temp.path().join("telltale-events.jsonl");
        fs::write(&log_path, format!("{valid}\n{invalid}\n")).expect("write log");
        for args in [
            &[][..],
            &["--format", "summary"][..],
            &["--format", "elastic-bulk"][..],
            &["--correlate"][..],
            &["--timeline", "--session-id", "session-a"][..],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
                .args(["export", "--log-path"])
                .arg(&log_path)
                .args(args)
                .output()
                .expect("run telltale export");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{label} {args:?}: {stderr}");
            assert!(output.stdout.is_empty(), "{label} {args:?} wrote a prefix");
            assert!(
                stderr.starts_with("invalid event at ")
                    && stderr.ends_with(":2: historical_schema_violation\n"),
                "{label} {args:?}: {stderr}"
            );
        }
    }
}

/// Two detections share a timestamp; the timeline keeps journal order for the
/// tie. Exact bytes pin entry layout, response sanitization and summaries.
#[test]
fn export_timeline_json_and_text_bytes_are_stable_with_timestamp_ties() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let mut activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-0000000000c1",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "tie-session",
        &[],
    );
    activity["agent"] = Value::String("codex".to_string());
    activity["evidence"] = serde_json::json!([{
        "field": "record_counts",
        "redacted_value": "{\"tool_call\":3}",
        "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }]);
    let mut high = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-0000000000c2",
        "2026-05-01T00:00:30.000Z",
        "high",
        "codex",
        "tie-session",
        &["secret.test", "mcp.test"],
    );
    high["tool_name"] = Value::String("shell".to_string());
    high["evidence"] = serde_json::json!([{
        "field": "tool_input",
        "redacted_value": "visible",
        "hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }]);
    let critical = native_test_event(
        "detection",
        "telltale-00000000-0000-4000-8000-0000000000c3",
        "2026-05-01T00:00:30.000Z",
        "critical",
        "codex",
        "tie-session",
        &["mcp.test"],
    );
    fs::write(&log_path, format!("{high}\n{activity}\n{critical}\n")).expect("write log");

    let json = export_log(&log_path, &["--timeline", "--session-id", "tie-session"]);
    let text = export_log(
        &log_path,
        &[
            "--timeline",
            "--session-id",
            "tie-session",
            "--format",
            "timeline-text",
        ],
    );
    assert_eq!(
        String::from_utf8_lossy(&json.stdout),
        EXPECTED_TIE_TIMELINE_JSON
    );
    assert_eq!(
        String::from_utf8_lossy(&text.stdout),
        EXPECTED_TIE_TIMELINE_TEXT
    );
}

const EXPECTED_TIE_TIMELINE_JSON: &str = "{\"agent\":\"codex\",\"client\":\"codex\",\"detection_count\":2,\"entries\":[{\"event_type\":\"activity\",\"evidence\":[{\"field\":\"record_counts\",\"hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}],\"index\":0,\"severity\":\"informational\",\"timestamp\":\"2026-05-01T00:00:00.000Z\"},{\"categories\":[\"synthetic\"],\"event_type\":\"detection\",\"evidence\":[{\"field\":\"tool_input\",\"hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}],\"index\":1,\"response\":{\"escalation\":\"security_review_required\",\"investigation_summary\":\"high Telltale detection matched secret.test,mcp.test in synthetic; review redacted evidence, timeline anchors when present, and the local source session before containment.\",\"recommended_action\":\"investigate\",\"response_playbook\":\"telltale-playbook-mcp-prompt-injection\"},\"rule_ids\":[\"secret.test\",\"mcp.test\"],\"severity\":\"high\",\"timestamp\":\"2026-05-01T00:00:30.000Z\",\"tool_name\":\"shell\"},{\"categories\":[\"synthetic\"],\"event_type\":\"detection\",\"index\":2,\"response\":{\"escalation\":\"security_review_required\",\"investigation_summary\":\"critical Telltale detection matched mcp.test in synthetic; review redacted evidence, timeline anchors when present, and the local source session before containment.\",\"recommended_action\":\"investigate_immediately\",\"response_playbook\":\"telltale-playbook-mcp-prompt-injection\"},\"rule_ids\":[\"mcp.test\"],\"severity\":\"critical\",\"timestamp\":\"2026-05-01T00:00:30.000Z\"}],\"entry_count\":3,\"event_type\":\"timeline\",\"has_triage\":false,\"max_severity\":\"critical\",\"model\":null,\"provider\":null,\"record_status\":\"native\",\"risk_summary\":{\"max_severity\":\"critical\",\"risky_action_count\":2,\"tool_call_count\":3,\"top_categories\":[\"synthetic\"],\"top_rule_ids\":[\"mcp.test\",\"secret.test\"],\"triage_ran\":false},\"session_id\":\"tie-session\"}\n";
const EXPECTED_TIE_TIMELINE_TEXT: &str = "Timeline tie-session (codex)\nAgent: codex | Model: unknown | Provider: unknown\nEntries: 3 | Detections: 2 | Max severity: critical | Triage: no\nRisk: tool_calls=3 risky_actions=2 max_severity=critical triage_ran=no top_rules=mcp.test, secret.test top_categories=synthetic\n[0] 2026-05-01T00:00:00.000Z informational activity\n  Evidence: record_counts hash=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n[1] 2026-05-01T00:00:30.000Z high detection tool=shell\n  Rules: secret.test, mcp.test\n  Categories: synthetic\n  Evidence: tool_input hash=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n  Recommended action: investigate\n  Playbook: telltale-playbook-mcp-prompt-injection\n  Summary: high Telltale detection matched secret.test,mcp.test in synthetic; review redacted evidence, timeline anchors when present, and the local source session before containment.\n  Escalation: security_review_required\n[2] 2026-05-01T00:00:30.000Z critical detection\n  Rules: mcp.test\n  Categories: synthetic\n  Recommended action: investigate_immediately\n  Playbook: telltale-playbook-mcp-prompt-injection\n  Summary: critical Telltale detection matched mcp.test in synthetic; review redacted evidence, timeline anchors when present, and the local source session before containment.\n  Escalation: security_review_required\n";
