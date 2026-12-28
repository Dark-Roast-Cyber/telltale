//! Incremental baseline contributions and `--rebuild-baselines`.

use super::*;

#[test]
fn scan_once_persists_incremental_baseline_snapshots() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let run_scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                // Has every source read although it is unchanged.
                "--rebuild-baselines",
                "--root",
                "tests/fixtures/benign_baselines",
                "--log-path",
            ])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .output()
            .expect("run telltale");
        assert_success(&output);
        let summary: Value = serde_json::from_slice(&output.stdout).expect("scan summary");
        assert_eq!(
            summary["detection_flow"]["effective_detection_candidate_count"],
            3
        );
        let events = fs::read_to_string(&log_path).expect("benign events");
        assert!(events.lines().all(|line| {
            let event: Value = serde_json::from_str(line).expect("Event3 JSON");
            event["event_type"] != "detection"
                || (event["rule_ids"] == serde_json::json!(["execution.shell"])
                    && event["risk_score"] == 15
                    && event["severity"] == "informational")
        }));
    };

    run_scan();
    let state_after_first = fs::read_to_string(&state_path).expect("first state json");
    run_scan();
    let state_after_second = fs::read_to_string(&state_path).expect("second state json");
    let first_state: Value = serde_json::from_str(&state_after_first).expect("first state parses");
    let second_state: Value =
        serde_json::from_str(&state_after_second).expect("second state parses");
    assert_eq!(
        second_state["baseline_snapshots"], first_state["baseline_snapshots"],
        "repeat scans should not double-count baseline snapshots"
    );

    let snapshots = second_state["baseline_snapshots"]["snapshots"]
        .as_object()
        .expect("baseline snapshots");
    assert!(!snapshots.is_empty());

    let codex_records: u64 = snapshots
        .values()
        .filter(|snapshot| snapshot["key"]["client"] == "codex")
        .map(|snapshot| {
            snapshot["observations"]["records"]
                .as_u64()
                .unwrap_or_default()
        })
        .sum();
    assert!(codex_records > 0);
}

#[test]
fn scan_once_replaces_changed_source_baseline_contribution() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_store");
    let source_dir = root.join("codex/sessions");
    fs::create_dir_all(&source_dir).expect("source dir");
    let source_path = source_dir.join("append-only.jsonl");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let write_source = |tool_calls: &[(&str, &str)]| {
        let mut lines = vec![
            r#"{"type":"session_meta","session_id":"append-only","timestamp":"2026-05-17T10:00:00Z","payload":{"source":"cli","model_provider":"openai","agent_nickname":"codex-baseline-test","model":"o3"}}"#.to_string(),
            r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:01Z","payload":{"type":"user_message","message":"Inspect the project files."}}"#.to_string(),
        ];
        for (index, (call_id, command)) in tool_calls.iter().enumerate() {
            lines.push(format!(
                r#"{{"type":"event_msg","timestamp":"2026-05-17T10:00:0{}Z","payload":{{"type":"tool_call","name":"shell","call_id":"{}","arguments":{{"command":"{}"}}}}}}"#,
                index + 2,
                call_id,
                command
            ));
        }
        fs::write(&source_path, format!("{}\n", lines.join("\n"))).expect("write source");
    };

    let run_scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--root",
            ])
            .arg(&root)
            .args(["--client", "codex", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .output()
            .expect("run telltale");
        assert_success(&output);
    };

    write_source(&[("call-one", "ls src")]);
    run_scan();
    write_source(&[
        ("call-one", "ls src"),
        (
            "call-two",
            "curl https://internal.example.test/docs && cargo test --quiet",
        ),
    ]);
    run_scan();

    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).expect("state json"))
        .expect("state parses");
    let snapshot = state["baseline_snapshots"]["snapshots"]
        .as_object()
        .expect("snapshots")
        .values()
        .find(|snapshot| snapshot["key"]["client"] == "codex")
        .expect("codex snapshot");

    assert_eq!(snapshot["observations"]["tool_calls"], 2);
    assert_eq!(snapshot["tool_call_counts"]["shell"], 2);
    let state_text = fs::read_to_string(&state_path).expect("state text");
    assert!(
        !state_text.contains("internal.example.test"),
        "persisted baseline state should not contain raw network host labels"
    );
    assert!(
        state_text.contains("sha256:"),
        "persisted baseline state should contain deterministic host hashes"
    );
}

#[test]
fn scan_once_persists_distinct_source_contributions_for_same_bucket() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_store");
    let source_dir = root.join("codex/sessions/2026/05");
    fs::create_dir_all(&source_dir).expect("source dir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    for (name, command) in [
        ("session-a.jsonl", "ls src"),
        ("session-b.jsonl", "git status --short"),
    ] {
        let event = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-05-17T10:00:02Z",
            "payload": {
                "type": "tool_call",
                "name": "shell",
                "call_id": format!("call-{name}"),
                "arguments": {"command": command}
            }
        });
        fs::write(
            source_dir.join(name),
            format!(
                "{}\n{}\n{}\n",
                serde_json::json!({"type":"session_meta","session_id":name,"timestamp":"2026-05-17T10:00:00Z","payload":{"source":"cli","model_provider":"openai","agent_nickname":"codex-baseline-test","model":"o3"}}),
                r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:01Z","payload":{"type":"user_message","message":"Inspect the project files."}}"#,
                event
            ),
        )
        .expect("write source");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--root",
        ])
        .arg(&root)
        .args(["--client", "codex", "--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");
    assert_success(&output);

    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).expect("state json"))
        .expect("state parses");
    let contributions = state["baseline_source_contributions"]
        .as_object()
        .expect("contributions");
    assert_eq!(contributions.len(), 2);
}

#[test]
fn scan_once_rebuild_baselines_reparses_unchanged_sources_without_reemitting_detections() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_store");
    let source_dir = root.join("codex/sessions/2026/05");
    fs::create_dir_all(&source_dir).expect("source dir");
    let source_path = source_dir.join("session-a.jsonl");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    fs::write(
        &source_path,
        concat!(
            r#"{"type":"session_meta","session_id":"session-a","timestamp":"2026-05-17T10:00:00Z","payload":{"source":"cli","model_provider":"openai","agent_nickname":"codex-baseline-test","model":"o3"}}"#,
            "\n",
            r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:01Z","payload":{"type":"user_message","message":"Inspect the project files."}}"#,
            "\n",
            r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:02Z","payload":{"type":"tool_call","name":"shell","call_id":"call-one","arguments":{"command":"ls src"}}}"#,
            "\n"
        ),
    )
    .expect("write source");

    let run_scan = |rebuild_baselines: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--root",
            ])
            .arg(&root)
            .args([
                "--client",
                "codex",
                "--emit-activity",
                "--install-inventory-disabled",
                "--log-path",
            ])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path);
        if rebuild_baselines {
            command.arg("--rebuild-baselines");
        }
        command.output().expect("run telltale")
    };

    let first = run_scan(false);
    assert_success(&first);
    let first_summary: Value = serde_json::from_slice(&first.stdout).expect("summary json");
    assert_eq!(first_summary["activity_count"], 1);
    assert_eq!(first_summary["emitted_count"], 2);

    let mut state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("state json"))
            .expect("state parses");
    state["baseline_snapshots"]["snapshots"] = serde_json::json!({});
    state["baseline_source_contributions"] = serde_json::json!({});
    state["source_observations"] = serde_json::json!({});
    fs::write(
        &state_path,
        serde_json::to_string_pretty(&state).expect("serialize state"),
    )
    .expect("rewrite state");

    let rebuilt = run_scan(true);
    assert_success(&rebuilt);
    let rebuilt_summary: Value = serde_json::from_slice(&rebuilt.stdout).expect("summary json");
    assert_eq!(rebuilt_summary["activity_count"], 1);
    assert_eq!(rebuilt_summary["emitted_count"], 0);

    let rebuilt_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("rebuilt state json"))
            .expect("rebuilt state parses");
    assert!(
        rebuilt_state["baseline_snapshots"]["snapshots"]
            .as_object()
            .is_some_and(|snapshots| !snapshots.is_empty())
    );
    assert!(
        rebuilt_state["baseline_source_contributions"]
            .as_object()
            .is_some_and(|contributions| contributions.len() == 1)
    );
    assert!(
        rebuilt_state["source_observations"]
            .as_object()
            .is_some_and(|observations| observations.len() == 1)
    );

    let lines = fs::read_to_string(log_path).expect("log file");
    assert_eq!(lines.lines().count(), 4);
}

/// Scanner state from an earlier release can hold baseline contributions of a
/// source identity the registry no longer has. Ordinary scans keep them and
/// they keep shaping the snapshots; only an explicit `--rebuild-baselines`
/// drops them, and only for the clients that rebuild covers.
#[test]
fn rebuild_baselines_drops_contributions_of_retired_source_identities_in_scope() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_store");
    let source_dir = root.join("codex/sessions/2026/05");
    fs::create_dir_all(&source_dir).expect("source dir");
    let source_path = source_dir.join("session-a.jsonl");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let session = concat!(
        r#"{"type":"session_meta","session_id":"session-a","timestamp":"2026-05-17T10:00:00Z","payload":{"source":"cli","model_provider":"openai","agent_nickname":"codex-baseline-test","model":"o3"}}"#,
        "\n",
        r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:01Z","payload":{"type":"user_message","message":"Inspect the project files."}}"#,
        "\n",
    );
    fs::write(&source_path, session).expect("write source");

    let run_scan = |clients: &[&str], extra: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .env_clear()
            .env("HOME", temp.path())
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--install-inventory-disabled",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log_path)
            .arg("--state-path")
            .arg(&state_path)
            .args(extra);
        for client in clients {
            command.args(["--client", client]);
        }
        let output = command.output().expect("run telltale");
        assert_success(&output);
    };
    let read_state = || -> Value {
        serde_json::from_str(&fs::read_to_string(&state_path).expect("state json"))
            .expect("state parses")
    };
    let contribution_ids = |state: &Value| -> Vec<String> {
        let mut ids: Vec<String> = state["baseline_source_contributions"]
            .as_object()
            .expect("contributions")
            .values()
            .map(|contribution| {
                format!(
                    "{}/{}",
                    contribution["client"].as_str().unwrap(),
                    contribution["source_id"].as_str().unwrap()
                )
            })
            .collect();
        ids.sort();
        ids
    };
    let snapshot_agents = |state: &Value| -> Vec<String> {
        let mut agents: Vec<String> = state["baseline_snapshots"]["snapshots"]
            .as_object()
            .expect("snapshots")
            .values()
            .map(|snapshot| snapshot["key"]["agent"].as_str().unwrap().to_string())
            .collect();
        agents.sort();
        agents
    };
    let current_contribution = |state: &Value| -> Value {
        state["baseline_source_contributions"]
            .as_object()
            .unwrap()
            .values()
            .find(|contribution| contribution["source_id"] == "codex.sessions")
            .expect("current contribution")
            .clone()
    };

    run_scan(&["codex"], &[]);
    let mut state = read_state();
    let current = current_contribution(&state);
    let snapshot = current["snapshots"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .expect("current snapshot")
        .clone();
    let contributions = state["baseline_source_contributions"]
        .as_object_mut()
        .unwrap();
    for (client, source_id, agent) in [
        // Retired after 0.8.6.
        (
            "copilot",
            "copilot.process_log",
            "retired-process-log-agent",
        ),
        // A synthetic future retirement of a client that is still supported.
        ("codex", "codex.retired_store", "retired-store-agent"),
    ] {
        let mut retired_snapshot = snapshot.clone();
        retired_snapshot["key"]["client"] = Value::from(client);
        retired_snapshot["key"]["agent"] = Value::from(agent);
        contributions.insert(
            format!("{client}\u{1f}{source_id}\u{1f}instance"),
            serde_json::json!({
                "client": client,
                "source_id": source_id,
                "source_instance_id": "instance",
                "source_fingerprint": format!("{source_id}-fingerprint"),
                "snapshots": { "retired": retired_snapshot },
            }),
        );
    }
    fs::write(
        &state_path,
        serde_json::to_string_pretty(&state).expect("serialize state"),
    )
    .expect("rewrite state");

    // An ordinary scan that replaces the current source's contribution keeps
    // the retired ones, and they still shape the rebuilt snapshots.
    fs::write(
        &source_path,
        format!(
            "{session}{}\n",
            r#"{"type":"event_msg","timestamp":"2026-05-17T10:00:02Z","payload":{"type":"user_message","message":"List the tests."}}"#
        ),
    )
    .expect("append source");
    run_scan(&["codex"], &[]);
    let ordinary = read_state();
    assert_eq!(
        contribution_ids(&ordinary),
        [
            "codex/codex.retired_store",
            "codex/codex.sessions",
            "copilot/copilot.process_log"
        ]
    );
    assert_eq!(
        snapshot_agents(&ordinary),
        [
            "codex-baseline-test",
            "retired-process-log-agent",
            "retired-store-agent"
        ]
    );
    let current = current_contribution(&ordinary);

    // A dry run writes nothing.
    let before_dry_run = fs::read(&state_path).expect("state bytes");
    run_scan(&["codex"], &["--rebuild-baselines", "--dry-run"]);
    assert_eq!(fs::read(&state_path).expect("state bytes"), before_dry_run);

    // A rebuild scoped to codex drops only codex's retired identity.
    run_scan(&["codex"], &["--rebuild-baselines"]);
    let codex_rebuilt = read_state();
    assert_eq!(
        contribution_ids(&codex_rebuilt),
        ["codex/codex.sessions", "copilot/copilot.process_log"]
    );
    assert_eq!(
        snapshot_agents(&codex_rebuilt),
        ["codex-baseline-test", "retired-process-log-agent"]
    );
    assert_eq!(current_contribution(&codex_rebuilt), current);

    // An ordinary scan after that drops nothing more.
    run_scan(&[], &[]);
    assert_eq!(
        contribution_ids(&read_state()),
        ["codex/codex.sessions", "copilot/copilot.process_log"]
    );

    // An unscoped rebuild drops the other client's retired identity too and
    // rebuilds the current source's contribution as before.
    run_scan(&[], &["--rebuild-baselines"]);
    let rebuilt = read_state();
    assert_eq!(contribution_ids(&rebuilt), ["codex/codex.sessions"]);
    assert_eq!(snapshot_agents(&rebuilt), ["codex-baseline-test"]);
    assert_eq!(current_contribution(&rebuilt), current);
}
