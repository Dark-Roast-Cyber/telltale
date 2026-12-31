//! Log, state and configuration paths, and JSONL log size limits.

use super::*;

#[test]
fn scan_summary_reports_log_and_state_path_precedence() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let env_log = temp.path().join("env-events.jsonl");
    let env_state = temp.path().join("env-state.json");

    let profile = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--dry-run",
            "--no-local-config",
            "--path-profile",
            "project",
            "--root",
        ])
        .arg(&root)
        .arg("--install-inventory-disabled")
        .env("TELLTALE_LOG_PATH", "")
        .env("TELLTALE_STATE_PATH", "")
        .output()
        .expect("run profile scan");
    assert!(profile.status.success());
    let profile_summary: Value = serde_json::from_slice(&profile.stdout).expect("summary json");
    assert_eq!(
        profile_summary["effective_configuration"]["paths"]["log"]["origin"],
        "path_profile"
    );
    assert_eq!(
        profile_summary["effective_configuration"]["paths"]["state"]["origin"],
        "path_profile"
    );
    assert_eq!(
        profile_summary["effective_configuration"]["paths"]["log"]["path_hash"],
        path_hash(Path::new("logs/telltale-events.jsonl"))
    );
    assert_eq!(
        profile_summary["effective_configuration"]["paths"]["state"]["path_hash"],
        path_hash(Path::new("state/telltale-state.json"))
    );

    let environment = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
        .arg(&root)
        .arg("--install-inventory-disabled")
        .env("TELLTALE_LOG_PATH", &env_log)
        .env("TELLTALE_STATE_PATH", &env_state)
        .output()
        .expect("run environment scan");
    assert!(environment.status.success());
    let environment_summary: Value =
        serde_json::from_slice(&environment.stdout).expect("summary json");
    assert_eq!(
        environment_summary["effective_configuration"]["paths"]["log"]["origin"],
        "environment"
    );
    assert_eq!(
        environment_summary["effective_configuration"]["paths"]["state"]["origin"],
        "environment"
    );
    assert_eq!(
        environment_summary["effective_configuration"]["paths"]["log"]["path_hash"],
        path_hash(&env_log)
    );

    let cli_log = temp.path().join("cli-events.jsonl");
    let cli_state = temp.path().join("cli-state.json");
    let cli = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
        .arg(&root)
        .args(["--log-path"])
        .arg(&cli_log)
        .args(["--state-path"])
        .arg(&cli_state)
        .arg("--install-inventory-disabled")
        .env("TELLTALE_LOG_PATH", &env_log)
        .env("TELLTALE_STATE_PATH", &env_state)
        .output()
        .expect("run cli scan");
    assert!(cli.status.success());
    let cli_summary: Value = serde_json::from_slice(&cli.stdout).expect("summary json");
    assert_eq!(
        cli_summary["effective_configuration"]["paths"]["log"]["origin"],
        "cli"
    );
    assert_eq!(
        cli_summary["effective_configuration"]["paths"]["state"]["origin"],
        "cli"
    );
    assert_eq!(
        cli_summary["effective_configuration"]["paths"]["state"]["path_hash"],
        path_hash(&cli_state)
    );
}

#[test]
fn scan_rotates_jsonl_when_max_size_exceeded() {
    let temp = tempdir().expect("tempdir");
    let fixture_root = std::env::current_dir()
        .expect("current dir")
        .join("tests/fixtures/session_stores");
    let log_path = temp.path().join("logs/telltale-events.jsonl");

    // First scan creates the file (no rotation since file doesn't exist yet).
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--root",
            fixture_root.to_str().expect("fixture path"),
            "--path-profile",
            "project",
            "--log-rotate-max-size",
            "1",
            "--log-rotate-keep",
            "3",
            "--max-sources",
            "1",
            "--emit-activity",
        ])
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "first scan stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        log_path.exists(),
        "active log file should exist after first scan"
    );

    // Second scan should trigger rotation (file exists and exceeds 1 byte).
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--root",
            fixture_root.to_str().expect("fixture path"),
            "--path-profile",
            "project",
            "--log-rotate-max-size",
            "1",
            "--log-rotate-keep",
            "3",
            "--max-sources",
            "1",
            "--emit-activity",
            "--backfill",
        ])
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "second scan stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The active file should still exist with fresh content.
    assert!(
        log_path.exists(),
        "active log file should exist after rotation"
    );

    // At least one rotated file should exist.
    let parent = log_path.parent().expect("parent");
    let rotated: Vec<_> = std::fs::read_dir(parent)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("telltale-events-") && name.ends_with(".jsonl")
        })
        .collect();
    assert!(
        !rotated.is_empty(),
        "expected at least one rotated file after exceeding max size"
    );

    // Rotated file should have a date in the name.
    let rotated_name = rotated[0].file_name().to_string_lossy().to_string();
    assert!(
        rotated_name.contains("telltale-events-2"),
        "rotated file should be date-stamped: {rotated_name}"
    );
}

#[test]
fn scan_with_log_rotate_disabled_does_not_rotate() {
    let temp = tempdir().expect("tempdir");
    let fixture_root = std::env::current_dir()
        .expect("current dir")
        .join("tests/fixtures/session_stores");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    // A one-byte limit rotates on the second scan unless rotation is disabled
    // (scan_rotates_jsonl_when_max_size_exceeded).
    let scan = |extra: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .current_dir(temp.path())
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--root",
                fixture_root.to_str().expect("fixture path"),
                "--path-profile",
                "project",
                "--log-rotate-max-size",
                "1",
                "--log-rotate-disabled",
                "--max-sources",
                "1",
                "--emit-activity",
            ])
            .args(extra)
            .output()
            .expect("run telltale");
        assert_success(&output);
    };
    scan(&[]);
    let first = fs::metadata(&log_path).expect("active log file").len();
    scan(&["--backfill"]);

    assert!(
        fs::metadata(&log_path).expect("active log file").len() > first,
        "the second scan appends to the same file"
    );
    let rotated: Vec<_> = std::fs::read_dir(log_path.parent().expect("parent"))
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("telltale-events-") && name.ends_with(".jsonl")
        })
        .collect();
    assert!(
        rotated.is_empty(),
        "no rotated files when --log-rotate-disabled is set"
    );
}

#[test]
fn scan_project_path_profile_separates_jsonl_telemetry_from_state() {
    let temp = tempdir().expect("tempdir");
    let fixture_root = std::env::current_dir()
        .expect("current dir")
        .join("tests/fixtures/session_stores");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--root",
            fixture_root.to_str().expect("fixture path"),
            "--path-profile",
            "project",
            "--max-sources",
            "1",
        ])
        .output()
        .expect("run telltale");

    assert_success(&output);

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["log_path"], "logs/telltale-events.jsonl");
    assert!(temp.path().join("logs/telltale-events.jsonl").is_file());
    assert!(temp.path().join("state/telltale-state.json").is_file());
    assert!(!temp.path().join("logs/telltale-state.json").exists());
}

#[test]
fn scan_uses_env_log_and_state_defaults() {
    let temp = tempdir().expect("tempdir");
    let fixture_root = std::env::current_dir()
        .expect("current dir")
        .join("tests/fixtures/session_stores");
    let log_path = temp.path().join("env-logs/telltale-events.jsonl");
    let state_path = temp.path().join("env-state/telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .current_dir(temp.path())
        .env("TELLTALE_LOG_PATH", &log_path)
        .env("TELLTALE_STATE_PATH", &state_path)
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--root",
            fixture_root.to_str().expect("fixture path"),
            "--max-sources",
            "1",
        ])
        .output()
        .expect("run telltale");

    assert_success(&output);

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["log_path"], "[sensitive-path]");
    assert!(log_path.is_file());
    assert!(state_path.is_file());
    assert!(!temp.path().join("logs/telltale-events.jsonl").exists());
    assert!(!temp.path().join("state/telltale-state.json").exists());
}

#[test]
fn scan_invalid_root_reports_privacy_safe_fallback_diagnostics() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("invalid-root-sentinel");
    let state_path = temp.path().join("telltale-state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
        .arg(&root)
        .arg("--state-path")
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("invalid-root-sentinel"));
    assert!(!stderr.contains("invalid-root-sentinel"));
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["source_discovery"]["checked_status"], "first_error");
    assert_eq!(
        summary["source_discovery"]["first_error_category"],
        "invalid_root"
    );
    assert_eq!(
        summary["source_discovery"]["best_effort_fallback_used"],
        true
    );
    assert_eq!(summary["source_discovery"]["returned_source_count"], 0);
    assert_eq!(summary["source_discovery"]["operational_source_count"], 0);
    assert_eq!(
        summary["diagnostic_warnings"],
        serde_json::json!([
            {
                "code": "source_discovery_degraded",
                "classification": "observed_failure",
                "basis": "source_discovery"
            },
            {
                "code": "no_sources_selected",
                "classification": "suspicious_zero",
                "basis": "source_selection"
            }
        ])
    );
}

#[test]
fn project_config_failures_are_aggregated_without_path_or_error_leakage() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("invalid-root-sentinel");
    let project = temp.path().join("valid-project");
    fs::create_dir_all(&project).expect("project");
    let good_config = temp.path().join("good-projects.yaml");
    let bad_config = temp.path().join("bad-projects-error-sentinel.yaml");
    fs::write(
        &good_config,
        format!(
            "projects:\n  - name: valid\n    path: '{}'\n",
            project.display()
        ),
    )
    .expect("good project config");
    fs::write(&bad_config, "projects: [not valid yaml").expect("bad project config");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(&root)
        .args(["--project-config"])
        .arg(&good_config)
        .args(["--project-config"])
        .arg(&bad_config)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for sentinel in ["bad-projects-error-sentinel", "not valid yaml"] {
        assert!(!stdout.contains(sentinel));
        assert!(!stderr.contains(sentinel));
    }
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["source_discovery"]["checked_status"], "first_error");
    assert_eq!(
        summary["source_discovery"]["first_error_category"],
        "invalid_root"
    );
    assert_eq!(
        summary["source_discovery"]["best_effort_fallback_used"],
        true
    );
    // Configured projects scope MCP inventory; no session source is
    // project-local.
    assert_eq!(summary["source_discovery"]["returned_source_count"], 0);
    assert!(
        summary["diagnostic_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "source_discovery_degraded")
    );
    assert_eq!(
        summary["source_discovery"]["project_configuration"],
        serde_json::json!({
            "mode": "configured_documents",
            "document_attempt_count": 2,
            "document_success_count": 1,
            "document_failure_count": 1,
            "loaded_project_count": 1,
        })
    );
    assert!(
        summary["diagnostic_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "project_config_load_failed")
    );
    let events = fs::read_to_string(&log_path).expect("events");
    assert!(!events.contains("bad-projects-error-sentinel"));
    assert!(!events.contains("not valid yaml"));
}

#[test]
fn explicit_root_reports_unused_session_store_environment() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    fs::create_dir_all(&root).expect("root");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let scan = |configure: &dyn Fn(&mut Command)| -> Vec<String> {
        let mut command = source_failure_scan(&root, &log_path, &state_path);
        command.arg("--dry-run");
        configure(&mut command);
        let output = command.output().expect("run scan");
        assert!(output.status.success(), "{output:?}");
        warning_codes(&serde_json::from_slice(&output.stdout).expect("summary json"))
    };
    let code = "session_store_environment_ignored".to_string();
    assert!(!scan(&|_| {}).contains(&code));
    assert!(
        !scan(&|command| {
            command.env("OPENCODE_DB", ":memory:").env("CODEX_HOME", "");
        })
        .contains(&code)
    );
    assert!(
        scan(&|command| {
            command.env("CODEX_HOME", temp.path().join("codex-home"));
        })
        .contains(&code)
    );
    assert!(
        scan(&|command| {
            command.env("OPENCODE_DB", "relocated.db");
        })
        .contains(&code)
    );
}

/// A home copied out of a sandbox is read like any other home, on its own. The
/// steps are in docs/session-sources.md, "Agents inside OpenShell (experimental)".
#[test]
fn a_copied_sandbox_home_is_scanned_by_its_own_root_only() {
    let temp = tempdir().expect("tempdir");
    let sandboxes = temp.path().join("sandboxes");
    let sandbox = sandboxes.join("demo");
    let claude = sandbox.join(".claude/projects/synthetic");
    let codex = sandbox.join(".codex/sessions/2026/04/27");
    let (host, work) = (temp.path().join("host"), temp.path().join("work"));
    for directory in [&claude, &codex, &host, &work] {
        fs::create_dir_all(directory).expect("directory");
    }
    let attack = super::watch_changed_only::attack("sandboxed");
    fs::write(claude.join("sandboxed.jsonl"), attack).expect("claude session");
    fs::write(codex.join("rollout.jsonl"), UC001_POSITIVE).expect("codex session");
    let scan = |root: &Path| -> Value {
        let output = isolated_session_store_command(&host, &work, "scan")
            .arg("--root")
            .arg(root)
            .output()
            .expect("run scan");
        assert_success(&output);
        serde_json::from_slice(&output.stdout).expect("summary json")
    };
    let detected = || -> Vec<Value> {
        log_events(&work.join("events.jsonl"))
            .into_iter()
            .filter(|event| event["event_type"] == "detection")
            .collect()
    };

    // The folder that holds the sandboxes is no home: nothing is found below it.
    let summary = scan(&sandboxes);
    assert!(warning_codes(&summary).contains(&"no_sources_selected".to_string()));
    assert_eq!(summary["detection_count"], 0, "{summary}");

    scan(&sandbox);
    let first = detected();
    for client in ["claude", "codex"] {
        assert!(
            first.iter().any(|event| event["client"] == client),
            "{client}: {first:?}"
        );
    }

    scan(&sandbox);
    assert_eq!(detected(), first);
}
