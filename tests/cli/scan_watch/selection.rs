//! Client filters, `--max-sources` and discovery scope.

use super::*;

#[test]
fn scan_once_client_filter_limits_discovered_sources() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--client",
            "qwen",
            "--log-path",
        ])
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
    let source_counts = summary["source_counts"]
        .as_object()
        .expect("source counts object");
    assert_eq!(source_counts.len(), 1);
    assert_eq!(source_counts["qwen.jsonl"], 2);
    assert_eq!(summary["source_discovery"]["returned_source_count"], 2);
    assert_eq!(summary["source_discovery"]["operational_source_count"], 2);

    let lines = fs::read_to_string(log_path).expect("log file");
    let events = lines
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
        .collect::<Vec<_>>();
    assert!(!events.is_empty());
    assert!(
        events
            .iter()
            .all(|event| event["client"] == "scanner" || event["client"] == "qwen")
    );
}

#[test]
fn scan_once_accepts_repeated_client_filters() {
    let temp = tempdir().expect("tempdir");
    let state_path = temp.path().join("telltale-state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--dry-run",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--client",
            "codex",
            "--client",
            "qwen",
        ])
        .arg("--state-path")
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    let source_counts = summary["source_counts"]
        .as_object()
        .expect("source counts object");
    assert_eq!(source_counts.len(), 4);
    assert_eq!(source_counts["codex.jsonl"], 50);
    assert_eq!(source_counts["codex.archived_jsonl"], 2);
    assert_eq!(source_counts["codex.headless_jsonl"], 2);
    assert_eq!(source_counts["qwen.jsonl"], 2);
}

#[test]
fn scan_and_watch_reject_an_unsupported_client_filter() {
    for args in [vec!["scan", "--once"], vec!["watch"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(&args)
            .args([
                "--dry-run",
                "--root",
                "tests/fixtures/session_stores",
                "--client",
                "unknown-agent",
            ])
            .output()
            .expect("run telltale");

        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unsupported client 'unknown-agent'; expected one of:"),
            "{args:?}: {stderr}"
        );
        // The message lists the clients that are supported.
        assert!(stderr.contains("codex"), "{args:?}: {stderr}");
        assert!(stderr.contains("qwen"), "{args:?}: {stderr}");
    }
}

#[test]
fn scan_once_max_sources_limits_discovered_sources() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--client",
            "qwen",
            "--max-sources",
            "1",
            "--log-path",
        ])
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
    let source_counts = summary["source_counts"]
        .as_object()
        .expect("source counts object");
    assert_eq!(source_counts.len(), 1);
    assert_eq!(source_counts["qwen.jsonl"], 1);
    assert_eq!(summary["source_discovery"]["returned_source_count"], 2);
    assert_eq!(summary["source_discovery"]["operational_source_count"], 1);

    let lines = fs::read_to_string(log_path).expect("log file");
    let events = lines
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
        .collect::<Vec<_>>();
    let health = events
        .iter()
        .find(|event| event["event_type"] == "health")
        .expect("health event");
    assert_eq!(health["source_counts"]["qwen.jsonl"], 1);
}

#[test]
fn scan_once_max_sources_rejects_zero() {
    // Argument validation rejects the value; an empty root keeps a regression
    // from falling through to a corpus or default-discovery scan.
    let root = tempdir().expect("tempdir");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
        .arg(root.path())
        .args(["--max-sources", "0"])
        .output()
        .expect("run telltale");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--max-sources must be greater than 0"));
}

#[cfg(windows)]
#[test]
fn scan_windows_opencode_desktop_with_default_home_and_data_home_roots() {
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let data_home = home.join(".local/share");
    fs::create_dir_all(data_home.join("opencode")).unwrap();
    fs::copy(
        "tests/fixtures/session_stores/opencode/opencode.db",
        data_home.join("opencode/opencode.db"),
    )
    .unwrap();
    let cli = home.join("AppData/Roaming/ai.opencode.desktop/cli/2.0.24/opencode-cli.exe");
    fs::create_dir_all(cli.parent().unwrap()).unwrap();
    fs::write(&cli, b"synthetic executable metadata").unwrap();

    for (index, root) in [Path::new("."), home.as_path(), data_home.as_path()]
        .into_iter()
        .enumerate()
    {
        let log = temp.path().join(format!("events-{index}.jsonl"));
        let state = temp.path().join(format!("state-{index}.json"));
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", home.join("AppData/Local"))
            .env("APPDATA", home.join("AppData/Roaming"))
            .current_dir(temp.path())
            .args([
                "scan",
                "--once",
                "--no-local-config",
                "--emit-activity",
                "--root",
            ])
            .arg(root)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["source_counts"]["opencode.sqlite"], 1);
        assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
        let events = fs::read_to_string(&log).unwrap();
        let events = events
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            events
                .iter()
                .any(|event| event["client"] == "opencode" && event["event_type"] == "activity")
        );
        let saved: Value = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
        let agents = saved["install_inventory"]["agents"]
            .as_array()
            .expect("saved inventory agents");
        let opencode = agents
            .iter()
            .find(|agent| agent["agent"] == "opencode")
            .unwrap();
        assert_eq!(opencode["installed"], true);
        assert_eq!(opencode["confidence"], "confirmed");
    }
}

#[test]
fn scan_client_filter_scopes_discovery_failures() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().canonicalize().expect("canonical tempdir");
    let home = root.join("home");
    let work = root.join("work");
    let sessions = home.join(".codex/sessions");
    fs::create_dir_all(&sessions).expect("Codex sessions");
    fs::create_dir(&work).expect("work directory");
    fs::write(sessions.join("rollout-synthetic.jsonl"), UC001_POSITIVE).expect("Codex source");

    for (clients, exit, parsed) in [
        (&["codex"][..], 0, 1),
        (&["opencode"][..], 3, 0),
        (&["codex", "opencode"][..], 3, 1),
        (&[][..], 3, 1),
    ] {
        let mut command = isolated_session_store_command(&home, &work, "scan");
        command
            .env("OPENCODE_DB", &work)
            .args(["--dry-run", "--fail-on-source-errors"]);
        for client in clients {
            command.args(["--client", client]);
        }
        let output = command.output().expect("scan");
        assert_eq!(output.status.code(), Some(exit), "{clients:?}: {output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).expect("summary");
        let discovery = &summary["source_discovery"];
        assert_eq!(discovery["best_effort_fallback_used"], exit == 3);
        assert_eq!(
            discovery["first_error_category"],
            serde_json::json!((exit == 3).then_some("traversal"))
        );
        assert_eq!(
            summary["source_processing"]["parse_success_source_count"],
            parsed
        );
    }
}
