//! Detection and process-chain correlation deduplication across scans.

use super::*;

#[test]
fn repeated_scans_suppress_duplicate_detections() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let run_scan = |extra: &[&str]| run_fixture_scan(&log_path, &state_path, extra);

    let first_summary = run_scan(&[]);
    assert_eq!(first_summary["detection_count"], 41);
    assert_eq!(first_summary["emitted_count"], 42);
    assert_source_processing_accounting(&first_summary);
    assert_detection_flow_accounting(&first_summary, 41, 0);

    let second_summary = run_scan(&[]);
    assert_eq!(second_summary["detection_count"], 41);
    assert_eq!(second_summary["emitted_count"], 0);
    assert_source_processing_accounting(&second_summary);
    assert_detection_flow_accounting(&second_summary, 0, 41);
    assert_eq!(
        second_summary["detection_flow"]["matched_rule_id_count"],
        167
    );
    assert!(
        !second_summary["diagnostic_warnings"]
            .as_array()
            .expect("diagnostic warnings")
            .iter()
            .any(|warning| warning["code"] == "no_effective_detection_candidates")
    );

    let lines_before_backfill = fs::read_to_string(&log_path)
        .expect("log file before backfill")
        .lines()
        .count();
    let backfill_summary = run_scan(&["--dry-run", "--backfill"]);
    assert_eq!(backfill_summary["detection_count"], 41);
    assert_eq!(
        backfill_summary["detection_flow"]["effective_detection_candidate_count"],
        41
    );
    assert_eq!(
        backfill_summary["detection_flow"]["emitted_detection_count"],
        41
    );
    assert_eq!(
        backfill_summary["detection_flow"]["state_deduplicated_detection_count"],
        0
    );
    assert_eq!(
        fs::read_to_string(&log_path)
            .expect("log file after backfill")
            .lines()
            .count(),
        lines_before_backfill
    );

    let lines = fs::read_to_string(log_path).expect("log file");
    assert_eq!(lines.lines().count(), 43);
}

#[test]
fn repeated_telltale_scans_share_state_and_deduplicate() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let run_scan = || {
        run_fixture_scan(
            &log_path,
            &state_path,
            &["--emit-activity", "--install-inventory-disabled"],
        )
    };

    let first_summary = run_scan();
    assert!(
        first_summary["detection_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        first_summary["activity_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        first_summary["emitted_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    let first_log = fs::read_to_string(&log_path).expect("first log");
    let first_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("first state"))
            .expect("first state json");
    let first_events = log_events(&log_path);
    assert!(
        first_events
            .iter()
            .any(|event| event["event_type"] == "detection")
    );
    assert!(
        first_events
            .iter()
            .any(|event| event["event_type"] == "activity")
    );

    let status = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["status", "--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale status");
    assert!(
        status.status.success(),
        "status stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_summary: Value = serde_json::from_slice(&status.stdout).expect("status json");
    assert_eq!(status_summary["status"], "ok");
    assert_eq!(status_summary["log_path"], "[sensitive-path]");
    assert_eq!(status_summary["state_path"], "[sensitive-path]");
    assert!(
        status_summary["detection_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );

    let second_summary = run_scan();
    assert_eq!(
        second_summary["detection_count"],
        first_summary["detection_count"]
    );
    assert_eq!(
        second_summary["activity_count"],
        first_summary["activity_count"]
    );
    assert_eq!(second_summary["emitted_count"], 0);
    assert_eq!(
        fs::read_to_string(&log_path).expect("second log"),
        first_log,
        "telltale must not duplicate first-scan telemetry"
    );
    let second_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("second state"))
            .expect("second state json");
    // A cursor's observation time is refreshed by every successful read;
    // its position is the dedup state.
    let positions = |state: &Value| {
        let mut cursors = state["sqlite_ingestion_cursors"].clone();
        for cursor in cursors.as_object_mut().unwrap().values_mut() {
            cursor
                .as_object_mut()
                .unwrap()
                .remove("observed_at_unix_ms");
        }
        cursors
    };
    assert_eq!(positions(&second_state), positions(&first_state));
    for field in [
        "seen_source_fingerprints",
        "seen_detection_fingerprints",
        "baseline_source_contributions",
        "baseline_snapshots",
        "install_inventory",
    ] {
        assert_eq!(
            second_state[field], first_state[field],
            "telltale must preserve dedup state field {field}"
        );
    }
}

#[test]
fn process_chain_correlations_deduplicate_across_scanner_restarts_without_hiding_new_occurrences() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("session_stores");
    let sessions = root.join("claude/projects/synthetic");
    fs::create_dir_all(&sessions).unwrap();
    let source = sessions.join("replay.jsonl");
    let initial = concat!(
        "{\"type\":\"assistant\",\"uuid\":\"message-a\",\"sessionId\":\"synthetic-replay\",\"timestamp\":\"2026-05-08T10:00:00Z\",",
        "\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"call-a\",\"name\":\"Bash\",",
        "\"input\":{\"command\":\"cmd.exe /c hostname & cmd.exe /c whoami\"}}]}}\n"
    );
    fs::write(&source, initial).unwrap();
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let run_scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--install-inventory-disabled",
                "--no-community-rules",
                "--client",
                "claude",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .env("TELLTALE_PROCESS_CHAIN_DETECTIONS", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["event_type"] == "process_chain")
            .collect::<Vec<_>>()
    };

    let first = run_scan();
    assert_eq!(first.len(), 3);
    assert_eq!(
        first[2]["rule_ids"],
        serde_json::json!(["procchain.correlation.host_then_account_discovery"])
    );
    assert_eq!(first[2]["risk_score"], 45);
    assert_eq!(first[2]["process"]["suppression_window_seconds"], 900);
    let repeated = run_scan();
    assert_eq!(
        repeated.len(),
        3,
        "a new process must reuse persisted deduplication"
    );
    assert_eq!(repeated, first);

    // Unrelated source growth does not make the old correlation new evidence.
    let grown = format!(
        "{initial}{}\n",
        r#"{"type":"assistant","uuid":"routine","sessionId":"synthetic-replay","timestamp":"2026-05-08T10:05:00Z","message":{"role":"assistant","content":[{"type":"text","text":"Synthetic routine update."}]}}"#
    );
    fs::write(&source, &grown).unwrap();
    assert_eq!(run_scan(), first);

    // Later actions outside the atomic suppression window still emit. The
    // existing per-scan correlation cap selects the original correlation.
    fs::write(
        &source,
        format!(
            "{grown}{}\n",
            r#"{"type":"assistant","uuid":"message-c","sessionId":"synthetic-replay","timestamp":"2026-05-08T12:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call-c","name":"Bash","input":{"command":"cmd.exe /c hostname & cmd.exe /c whoami"}}]}}"#
        ),
    )
    .unwrap();
    let appended = run_scan();
    assert_eq!(appended.len(), 5);
    assert_eq!(
        appended[3]["rule_ids"],
        serde_json::json!(["procchain.discovery.cmd_hostname"])
    );
    assert_eq!(
        appended[4]["rule_ids"],
        serde_json::json!(["procchain.discovery.cmd_whoami"])
    );
    assert_eq!(run_scan(), appended);

    // The same source/session/rule can carry a distinct occurrence. This call
    // occupies a new native source coordinate, not just a renamed call ID.
    fs::write(
        &source,
        concat!(
            "{\"type\":\"user\",\"sessionId\":\"synthetic-replay\",\"message\":{\"role\":\"user\",\"content\":\"Synthetic later window.\"}}\n",
            "{\"type\":\"assistant\",\"uuid\":\"message-b\",\"sessionId\":\"synthetic-replay\",\"timestamp\":\"2026-05-08T14:00:00Z\",",
            "\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"call-b\",\"name\":\"Bash\",",
            "\"input\":{\"command\":\"cmd.exe /c hostname & cmd.exe /c whoami\"}}]}}\n"
        ),
    )
    .unwrap();
    let fresh = run_scan();
    assert_eq!(fresh.len(), 8);
    assert_eq!(fresh[7]["rule_ids"], first[2]["rule_ids"]);
    assert_eq!(fresh[7]["session_id"], "synthetic-replay");
    assert_eq!(fresh[7]["event_time"], "2026-05-08T14:00:00.000Z");
    assert_ne!(fresh[7]["event_id"], first[2]["event_id"]);
    assert_eq!(run_scan(), fresh);
}

#[test]
fn process_chain_dedup_key_names_the_behaviour_and_repeats_across_emissions() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("session_stores");
    let sessions = root.join("claude/projects/synthetic");
    fs::create_dir_all(&sessions).unwrap();
    let line = |session: &str, call: &str, timestamp: &str, command: &str| {
        format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "uuid": format!("message-{call}"),
                "sessionId": session,
                "timestamp": timestamp,
                "message": {"role": "assistant", "content": [{
                    "type": "tool_use",
                    "id": call,
                    "name": "Bash",
                    "input": {"command": command},
                }]},
            })
        )
    };
    let source = sessions.join("first.jsonl");
    let initial = format!(
        "{}{}",
        line(
            "synthetic-first",
            "call-a",
            "2026-05-08T10:00:00Z",
            "cmd.exe /c whoami"
        ),
        line(
            "synthetic-first",
            "call-b",
            "2026-05-08T10:01:00Z",
            "cmd.exe /c vssadmin delete shadows /all /quiet"
        ),
    );
    fs::write(&source, &initial).unwrap();
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let run_scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--install-inventory-disabled",
                "--no-community-rules",
                "--client",
                "claude",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .env("TELLTALE_PROCESS_CHAIN_DETECTIONS", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["event_type"] == "process_chain")
            .collect::<Vec<_>>()
    };

    let with_rule = |events: &[Value], rule: &str, session: &str| {
        events
            .iter()
            .filter(|event| event["rule_ids"][0] == rule && event["session_id"] == session)
            .cloned()
            .collect::<Vec<_>>()
    };
    let repeat_count = |event: &Value| {
        event["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["field"] == "repeat_count")
            .map(|item| item["redacted_value"].clone())
    };

    let first = run_scan();
    let shadow_delete = with_rule(
        &first,
        "procchain.impact.vssadmin_shadow_delete",
        "synthetic-first",
    );
    assert_eq!(shadow_delete.len(), 1);
    assert_eq!(shadow_delete[0]["risk_score"], 88);
    assert_eq!(shadow_delete[0]["severity"], "high");
    assert_eq!(shadow_delete[0]["process"]["rule_severity"], "critical");

    let whoami = with_rule(&first, "procchain.discovery.cmd_whoami", "synthetic-first");
    assert_eq!(whoami.len(), 1);
    assert_eq!(repeat_count(&whoami[0]), None);
    assert_eq!(run_scan(), first, "an unchanged occurrence is not replayed");

    fs::write(
        &source,
        format!(
            "{initial}{}",
            line(
                "synthetic-first",
                "call-c",
                "2026-05-08T10:05:00Z",
                "cmd.exe /c whoami"
            )
        ),
    )
    .unwrap();
    fs::write(
        sessions.join("second.jsonl"),
        line(
            "synthetic-second",
            "call-d",
            "2026-05-08T10:00:00Z",
            "cmd.exe /c whoami",
        ),
    )
    .unwrap();
    let second = run_scan();
    assert_eq!(second.len(), first.len() + 2);

    // A repeat inside the suppression window changes the retained occurrence's
    // evidence, so that occurrence is emitted again as a new event.
    let reemitted = with_rule(&second, "procchain.discovery.cmd_whoami", "synthetic-first");
    assert_eq!(reemitted.len(), 2);
    assert_eq!(reemitted[0], whoami[0]);
    assert_eq!(repeat_count(&reemitted[1]), Some(Value::from("2")));
    assert_eq!(
        reemitted[1]["process"]["dedup_key"],
        whoami[0]["process"]["dedup_key"]
    );
    assert_eq!(
        reemitted[1]["process"]["source_event_id"],
        whoami[0]["process"]["source_event_id"]
    );
    assert_ne!(reemitted[1]["event_id"], whoami[0]["event_id"]);

    // The key names the behaviour, not the occurrence: another session running
    // the same chain carries the same key on a different occurrence.
    let other_session = with_rule(
        &second,
        "procchain.discovery.cmd_whoami",
        "synthetic-second",
    );
    assert_eq!(other_session.len(), 1);
    assert_eq!(
        other_session[0]["process"]["dedup_key"],
        whoami[0]["process"]["dedup_key"]
    );
    assert_ne!(
        other_session[0]["process"]["source_event_id"],
        whoami[0]["process"]["source_event_id"]
    );
    assert_ne!(
        shadow_delete[0]["process"]["dedup_key"],
        whoami[0]["process"]["dedup_key"]
    );
    assert_eq!(run_scan(), second);
}

#[test]
fn scan_preserves_process_chain_correlation_then_ordinary_detection_order_with_policy() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let mut records =
        include_str!("../../fixtures/custom_rules/custom-agent-behavior.jsonl").to_string();
    for (index, command) in [
        "cmd.exe /c hostname",
        "cmd.exe /c ipconfig /all",
        "cmd.exe /c net user /domain",
    ]
    .into_iter()
    .enumerate()
    {
        records.push_str(
            &serde_json::json!({
                "type": "response_item",
                "timestamp": format!("2026-05-08T10:0{index}:02Z"),
                "payload": {"type": "tool_call", "name": "shell", "arguments": command}
            })
            .to_string(),
        );
        records.push('\n');
    }
    fs::write(sessions.join("analysis.jsonl"), records).unwrap();
    let policy = temp.path().join("policy.yaml");
    fs::write(&policy, "name: analysis-order\n").unwrap();
    let log = temp.path().join("events.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--client",
            "codex",
            "--no-default-rules",
            "--rules",
        ])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/custom_rules/sigma-inspired-agent-behavior.yaml"
        ))
        .arg("--policy")
        .arg(&policy)
        .arg("--root")
        .arg(&root)
        .arg("--log-path")
        .arg(&log)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .env("TELLTALE_PROCESS_CHAIN_DETECTIONS", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<Value> = fs::read_to_string(log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let analysis: Vec<&Value> = events
        .iter()
        .filter(|event| {
            matches!(
                event["event_type"].as_str(),
                Some("process_chain" | "correlation" | "detection" | "scanner_error")
            )
        })
        .collect();
    assert_eq!(
        analysis
            .iter()
            .map(|event| event["event_type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "process_chain",
            "process_chain",
            "process_chain",
            "process_chain",
            "detection"
        ]
    );
    assert_eq!(
        analysis[3]["rule_ids"][0],
        "procchain.correlation.host_then_account_discovery"
    );
    assert_eq!(
        analysis[3]["signal_types"],
        serde_json::json!(["correlation"])
    );
    assert_eq!(
        analysis[4]["rule_ids"][0],
        "custom.agent.malicious_behavior"
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["detection_flow"]["policy_match_accounting"],
        serde_json::json!({
            "status": "available",
            "pre_policy_detection_candidate_count": 1,
            "fully_filtered_detection_candidate_count": 0,
            "filtered_rule_id_count": 0
        })
    );
}
