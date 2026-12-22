//! Malformed sources, outage alerts, exit status and `status`.

use super::*;

#[test]
fn scan_once_continues_after_malformed_source() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let codex_sessions = root.join("codex/sessions");
    fs::create_dir_all(&codex_sessions).expect("codex sessions dir");
    fs::write(
        codex_sessions.join("malformed-source.jsonl"),
        MALFORMED_SOURCE,
    )
    .expect("malformed fixture");
    fs::write(codex_sessions.join("uc001-positive.jsonl"), UC001_POSITIVE)
        .expect("positive fixture");

    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--root",
        ])
        .arg(&root)
        .args(["--install-inventory-disabled", "--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert_success(&output);
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["detection_count"], 2);
    assert_eq!(summary["emitted_count"], 2);
    assert_eq!(summary["source_processing"]["selected_source_count"], 2);
    assert_eq!(
        summary["source_processing"]["parse_success_source_count"],
        1
    );
    assert_eq!(summary["source_processing"]["empty_source_count"], 0);
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 1);
    assert_detection_flow_accounting(&summary, 1, 0);
    assert_eq!(
        summary["diagnostic_warnings"],
        serde_json::json!([
            {
                "code": "source_parse_error_observed",
                "classification": "observed_failure",
                "basis": "source_processing"
            },
            {
                "code": "source_coverage_partial",
                "classification": "coverage_limitation",
                "basis": "source_processing"
            }
        ])
    );
    assert_eq!(summary["source_counts"]["codex.jsonl"], 2);

    let events = log_events(&log_path);
    assert_eq!(events.len(), 3);
    assert!(events.iter().any(|event| event["event_type"] == "detection"
        && event["session_id"] == "uc001-positive"
        && event["severity"] == "critical"));
    assert!(events.iter().any(|event| {
        event["event_type"] == "scanner_error"
            && event["severity"] == "informational"
            && event["session_id"] == "scanner"
            && event["tags"]
                .as_array()
                .unwrap()
                .contains(&Value::String("parse_failure".to_string()))
    }));
}

#[test]
fn operational_alert_emitted_when_scanner_errors_exceed_threshold() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let codex_sessions = root.join("codex/sessions");
    fs::create_dir_all(&codex_sessions).expect("codex sessions dir");
    // Use a malformed source that triggers a scanner_error event.
    fs::write(
        codex_sessions.join("malformed-source.jsonl"),
        MALFORMED_SOURCE,
    )
    .expect("malformed fixture");

    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--root",
        ])
        .arg(&root)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .env("TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS", "0")
        .output()
        .expect("run telltale");

    assert_success(&output);

    let events = log_events(&log_path);

    let alert = events
        .iter()
        .find(|event| event["event_type"] == "operational_alert")
        .expect("operational_alert event should be present");
    assert_eq!(alert["severity"], "warning");
    assert_eq!(alert["client"], "scanner");
    assert_eq!(alert["session_id"], "scanner");
    assert!(
        alert["categories"]
            .as_array()
            .unwrap()
            .contains(&Value::String("operational".to_string()))
    );
    assert!(
        alert["tags"]
            .as_array()
            .unwrap()
            .contains(&Value::String("operational".to_string()))
    );
    assert!(
        alert["tags"]
            .as_array()
            .unwrap()
            .contains(&Value::String("scanner_health".to_string()))
    );
    assert_eq!(alert["risk_score"], 0);
    assert_eq!(alert["telltale_version"], env!("CARGO_PKG_VERSION"));

    // Verify the alert_type evidence field.
    let alert_type_evidence = alert["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["field"] == "alert_type")
        .expect("alert_type evidence");
    assert_eq!(
        alert_type_evidence["redacted_value"],
        "scanner_error_threshold_exceeded"
    );

    // Validate against the event schema.
    let validator = event_schema_validator();
    assert!(
        validator.is_valid(alert),
        "operational_alert event failed schema validation"
    );
}

#[test]
fn scanner_errors_below_threshold_raise_only_the_outage_alert_and_dedup_on_rescan() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let codex_sessions = root.join("codex/sessions");
    fs::create_dir_all(&codex_sessions).expect("codex sessions dir");
    fs::write(
        codex_sessions.join("malformed-source.jsonl"),
        MALFORMED_SOURCE,
    )
    .expect("malformed fixture");

    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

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
            .args(["--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .env("TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS", "5")
            .output()
            .expect("run telltale");

        assert_success(&output);
    };

    run_scan();

    let first_events = log_events(&log_path);

    assert!(
        first_events
            .iter()
            .any(|event| event["event_type"] == "scanner_error"),
        "first scan should emit a scanner_error event"
    );
    assert!(
        first_events
            .iter()
            .any(|event| event["event_type"] == "health"),
        "first scan should emit health for the new scanner error"
    );
    assert!(
        !first_events
            .iter()
            .any(|event| event["check_name"] == "scanner_error_threshold"),
        "the threshold alert should not be emitted when errors are below threshold"
    );
    // The malformed transcript is the only Codex source, so the client lost
    // every source: that is the separate outage alert.
    let alerts = first_events
        .iter()
        .filter(|event| event["event_type"] == "operational_alert")
        .collect::<Vec<_>>();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["check_name"], "operational_alert");
    assert_eq!(alerts[0]["severity"], "warning");
    assert_eq!(
        alerts[0]["evidence"][0]["redacted_value"],
        "source_parse_outage"
    );
    assert!(event_schema_validator().is_valid(alerts[0]));

    run_scan();

    let all_events = log_events(&log_path);

    let scanner_errors: Vec<_> = all_events
        .iter()
        .filter(|event| event["event_type"] == "scanner_error")
        .collect();
    assert_eq!(
        scanner_errors.len(),
        1,
        "second scan should suppress an unchanged scanner_error"
    );

    let health_events: Vec<_> = all_events
        .iter()
        .filter(|event| event["event_type"] == "health")
        .collect();
    assert_eq!(
        health_events.len(),
        1,
        "second scan should not emit health for an unchanged scanner_error"
    );
    assert_eq!(
        all_events
            .iter()
            .filter(|event| event["event_type"] == "operational_alert")
            .count(),
        1,
        "an unchanged outage alerts once, with its first scanner_error"
    );
}

fn source_failure_scan(root: &Path, log_path: &Path, state_path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_remove("CODEX_HOME")
        .env_remove("OPENCODE_DB")
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(root)
        .arg("--log-path")
        .arg(log_path)
        .arg("--state-path")
        .arg(state_path);
    command
}

#[test]
fn fail_on_source_errors_exits_three_after_partial_success_is_durable() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let sessions = root.join("codex/sessions/2026/04");
    fs::create_dir_all(&sessions).expect("codex sessions dir");
    fs::write(sessions.join("uc001-positive.jsonl"), UC001_POSITIVE).expect("positive fixture");
    fs::write(sessions.join("malformed-source.jsonl"), MALFORMED_SOURCE)
        .expect("malformed fixture");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");

    // The default stays best-effort: a completed scan exits zero.
    let default_log = temp.path().join("default-events.jsonl");
    let default_state = temp.path().join("default-state.json");
    let output = source_failure_scan(&root, &default_log, &default_state)
        .output()
        .expect("run default scan");
    assert_success(&output);

    let output = source_failure_scan(&root, &log_path, &state_path)
        .arg("--fail-on-source-errors")
        .output()
        .expect("run strict scan");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert!(warning_codes(&summary).contains(&"source_parse_error_observed".to_string()));
    assert_eq!(summary["detection_flow"]["emitted_detection_count"], 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("scan completed with source failures: source_parse_error_observed"),
        "{stderr}"
    );
    let events = fs::read_to_string(&log_path).expect("event log");
    assert!(events.contains("\"event_type\":\"detection\""));
    assert!(events.contains("\"event_type\":\"scanner_error\""));

    // Successful-source progress was installed before the failing exit.
    let output = source_failure_scan(&root, &log_path, &state_path)
        .arg("--fail-on-source-errors")
        .output()
        .expect("rerun strict scan");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["detection_flow"]["emitted_detection_count"], 0);
    assert_eq!(
        summary["detection_flow"]["state_deduplicated_detection_count"],
        1
    );

    // One source still parsed, so there is no client outage alert.
    let status = scan_status(&log_path, &state_path);
    assert_eq!(status["status"], "ok");
    assert_eq!(status["health_check_status"], "ok");
    assert_eq!(status["scanner_error_count"], 1);
    assert_eq!(status["attention_required"], true);
    assert_eq!(
        status["attention_reasons"],
        serde_json::json!(["scanner_errors"])
    );
}

#[test]
fn fail_on_source_errors_covers_discovery_failures_not_empty_roots() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");

    let output = source_failure_scan(&temp.path().join("missing-root"), &log_path, &state_path)
        .arg("--fail-on-source-errors")
        .output()
        .expect("scan missing root");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert!(warning_codes(&summary).contains(&"source_discovery_degraded".to_string()));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("source_discovery_degraded"),
        "{output:?}"
    );

    // No sources is suspicious, not a failure.
    let empty = temp.path().join("empty-root");
    fs::create_dir_all(&empty).expect("empty root");
    let output = source_failure_scan(&empty, &log_path, &state_path)
        .arg("--fail-on-source-errors")
        .output()
        .expect("scan empty root");
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert!(warning_codes(&summary).contains(&"no_sources_selected".to_string()));

    // Strict mode never adds persistence: a dry run writes nothing, and a
    // forensic history pass never reads or writes scan state.
    let dry_log = temp.path().join("dry.jsonl");
    let dry_state = temp.path().join("dry-state.json");
    let output = source_failure_scan(&temp.path().join("missing-root"), &dry_log, &dry_state)
        .args(["--fail-on-source-errors", "--dry-run"])
        .output()
        .expect("strict dry run");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!dry_log.exists() && !dry_state.exists());
    let history_log = temp.path().join("history.jsonl");
    let history_state = temp.path().join("history-state.json");
    let output = source_failure_scan(
        &temp.path().join("missing-root"),
        &history_log,
        &history_state,
    )
    .args(["--fail-on-source-errors", "--history", "all"])
    .output()
    .expect("strict history pass");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!history_state.exists());

    // Periodic scans keep running; the strict exit applies to one scan.
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--interval-seconds",
            "60",
            "--fail-on-source-errors",
        ])
        .output()
        .expect("run interval scan");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn status_reports_attention_for_source_outages_and_clears_for_clean_journals() {
    let temp = tempdir().expect("tempdir");
    let failing = temp.path().join("failing");
    fs::create_dir_all(failing.join("codex/sessions")).expect("codex sessions dir");
    fs::write(
        failing.join("codex/sessions/malformed-source.jsonl"),
        MALFORMED_SOURCE,
    )
    .expect("malformed fixture");
    let log_path = temp.path().join("failing-events.jsonl");
    let state_path = temp.path().join("failing-state.json");
    let output = source_failure_scan(&failing, &log_path, &state_path)
        .output()
        .expect("scan failing root");
    assert!(output.status.success(), "{output:?}");
    let status = scan_status(&log_path, &state_path);
    assert_eq!(status["status"], "ok");
    assert_eq!(status["health_check_status"], "ok");
    assert_eq!(status["attention_required"], true);
    assert_eq!(
        status["attention_reasons"],
        serde_json::json!(["scanner_errors", "source_parse_outage"])
    );

    let clean = temp.path().join("clean");
    fs::create_dir_all(clean.join("codex/sessions/2026/04")).expect("codex sessions dir");
    fs::write(
        clean.join("codex/sessions/2026/04/uc001-positive.jsonl"),
        UC001_POSITIVE,
    )
    .expect("positive fixture");
    let log_path = temp.path().join("clean-events.jsonl");
    let state_path = temp.path().join("clean-state.json");
    // A first scan records the inventory baseline in its health event.
    let output = source_failure_scan(&clean, &log_path, &state_path)
        .arg("--fail-on-source-errors")
        .output()
        .expect("scan clean root");
    assert!(output.status.success(), "{output:?}");
    let status = scan_status(&log_path, &state_path);
    assert_eq!(status["attention_required"], false);
    assert_eq!(status["attention_reasons"], serde_json::json!([]));
}

#[test]
fn status_attention_counts_every_accepted_scanner_error_count() {
    let temp = tempdir().expect("tempdir");
    let clean = temp.path().join("clean");
    fs::create_dir_all(clean.join("codex/sessions/2026/04")).expect("codex sessions dir");
    fs::write(
        clean.join("codex/sessions/2026/04/uc001-positive.jsonl"),
        UC001_POSITIVE,
    )
    .expect("positive fixture");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let output = source_failure_scan(&clean, &log_path, &state_path)
        .output()
        .expect("scan clean root");
    assert!(output.status.success(), "{output:?}");
    // A real emitted health record; only its count changes below.
    let health = fs::read_to_string(&log_path)
        .expect("event log")
        .lines()
        .find(|line| line.contains("\"event_type\":\"health\""))
        .expect("health record")
        .to_string();
    assert!(health.contains("\"scanner_error_count\":0"), "{health}");

    let journal = temp.path().join("count.jsonl");
    let status_for = |count: &str| {
        fs::write(
            &journal,
            health.replace(
                "\"scanner_error_count\":0",
                &format!("\"scanner_error_count\":{count}"),
            ) + "\n",
        )
        .expect("write journal");
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .arg("status")
            .arg("--log-path")
            .arg(&journal)
            .arg("--state-path")
            .arg(&state_path)
            .output()
            .expect("run telltale status")
    };
    for (count, required, reasons) in [
        ("0", false, serde_json::json!([])),
        ("7", true, serde_json::json!(["scanner_errors"])),
        // Above u64::MAX the schema still accepts the count.
        (
            "18446744073709551616",
            true,
            serde_json::json!(["scanner_errors"]),
        ),
    ] {
        let output = status_for(count);
        assert!(output.status.success(), "{count}: {output:?}");
        let status: Value = serde_json::from_slice(&output.stdout).expect("status json");
        assert_eq!(status["status"], "ok", "{count}");
        assert_eq!(status["attention_required"], required, "{count}");
        assert_eq!(status["attention_reasons"], reasons, "{count}");
    }
    // A negative count is rejected by the strict journal reader.
    let output = status_for("-1");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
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
