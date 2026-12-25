//! Scan summaries, coverage accounting and optional event kinds.

use super::*;

#[test]
fn scan_once_reports_ambiguous_copilot_launcher_without_claiming_install_or_session_coverage() {
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("PRIVATE_INSTALL_PATH/bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let launcher = if cfg!(windows) {
        "copilot.exe"
    } else {
        "copilot"
    };
    fs::write(bin.join(launcher), b"not executable: PRIVATE_CONTENT").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("PATH", &bin)
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(&home)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .arg("--log-path")
        .arg(temp.path().join("events.jsonl"));
    for key in ["SystemRoot", "windir"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let summary: Value = serde_json::from_str(&stdout).unwrap();
    let log = fs::read_to_string(temp.path().join("events.jsonl")).unwrap();
    let events = log
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect::<Vec<_>>();
    let inventory = events
        .iter()
        .find(|event| event["check_name"] == "install_inventory")
        .expect("install inventory event");
    assert!(event_schema_validator().is_valid(inventory));
    assert!(inventory["evidence"].as_array().unwrap().iter().any(|item| {
        item["redacted_value"].as_str().is_some_and(|value| value == "agent=copilot; installed=false; confidence=Partial; present_signals=executable:copilot")
    }));
    assert_eq!(summary["source_processing"]["selected_source_count"], 0);
    assert_eq!(summary["source_processing"]["parsed_record_count"], 0);
    for text in [&stdout, &log] {
        assert!(!text.contains("PRIVATE_INSTALL_PATH"));
        assert!(!text.contains("PRIVATE_CONTENT"));
    }
}

#[test]
fn scan_dry_run_reports_selected_source_coverage_without_private_details() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("PRIVATE-COVERAGE-PATH");
    let directory = root.join("codex/sessions");
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("PRIVATE-COVERAGE-ID.jsonl");
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let rules = temp.path().join("rules.yaml");
    fs::write(&rules, "title: synthetic\nid: cf07a880-903b-4121-8cfc-1fdfbfe9c3ab\nname: synthetic.coverage\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection_user_context:\n        message.user_text|re: 'NEVER-MATCH'\n    condition: selection_user_context\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n").unwrap();
    let scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args([
                "scan",
                "--once",
                "--dry-run",
                "--allow-fixtures",
                "--no-local-config",
                "--no-default-rules",
                "--install-inventory-disabled",
                "--root",
            ])
            .arg(&root)
            .arg("--rules")
            .arg(&rules)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "source rejection is not globally fatal: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!log.exists());
        assert!(!state.exists());
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = serde_json::json!({"source_processing": summary["source_processing"], "diagnostic_warnings": summary["diagnostic_warnings"]}).to_string();
        for marker in [
            "PRIVATE-COVERAGE-PATH",
            "PRIVATE-COVERAGE-ID",
            "PRIVATE-COVERAGE-CONTENT",
            "PRIVATE-COVERAGE-SESSION",
        ] {
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(marker),
                "stdout exposed privacy sentinel {marker}"
            );
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains(marker),
                "stderr exposed privacy sentinel {marker}"
            );
            assert!(!diagnostics.contains(marker));
        }
        summary
    };
    fs::write(&source, "{\"type\":\"user\",\"session_id\":\"PRIVATE-COVERAGE-SESSION\",\"content\":\"PRIVATE-COVERAGE-CONTENT\"}\n").unwrap();
    let complete = scan();
    assert_eq!(
        complete["source_processing"]["evaluation_complete_source_count"],
        1
    );
    assert_eq!(
        complete["source_processing"]["selected_source_coverage"],
        "complete"
    );
    // A tool call without source time limits process-chain visibility: a
    // successful but visibility-limited evaluation.
    fs::write(
        &source,
        "{\"type\":\"session_meta\",\"payload\":{\"session_id\":\"PRIVATE-COVERAGE-SESSION\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"function_call\",\"name\":\"exec\",\"call_id\":\"PRIVATE-COVERAGE-ID\",\"arguments\":{\"command\":\"PRIVATE-COVERAGE-CONTENT\"}}}\n",
    )
    .unwrap();
    let limited = scan();
    assert_eq!(
        limited["source_processing"]["visibility_limited_source_count"],
        1
    );
    assert_eq!(
        limited["source_processing"]["parse_success_source_count"],
        1
    );
    assert_eq!(
        limited["source_processing"]["accounting_complete_source_count"],
        1
    );
    assert_eq!(
        limited["source_processing"]["selected_source_coverage"],
        "partial"
    );
    assert!(
        limited["diagnostic_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "source_coverage_partial")
    );
    fs::write(&source, "{\"type\":\"user\",\"session_id\":\"PRIVATE-COVERAGE-SESSION\",\"content\":\"PRIVATE-COVERAGE-CONTENT\"}\n").unwrap();
    fs::write(
        directory.join("parse.jsonl"),
        "PRIVATE-COVERAGE-CONTENT invalid json\n",
    )
    .unwrap();
    // A record over a canonical bound is quarantined by itself. Its report
    // names the session by design, so this source uses a non-sentinel id.
    fs::write(directory.join("bound.jsonl"), format!("{}\n{}\n", serde_json::json!({"type":"user","session_id":"synthetic-bound-session","content":"ok"}), serde_json::json!({"type":"user","session_id":"synthetic-bound-session","content":"PRIVATE-COVERAGE-CONTENT".repeat(12_000)}))).unwrap();
    let mixed = scan();
    let processing = &mixed["source_processing"];
    assert_eq!(processing["selected_source_count"], 3);
    assert_eq!(processing["parse_success_source_count"], 2);
    assert_eq!(
        processing["parse_error_source_count"], 1,
        "rejected source is atomic"
    );
    assert_eq!(processing["selected_source_coverage"], "partial");
    let failures = processing["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert!(failures.iter().any(|f| f["stage"] == "Acquisition"
        && f["acquisition_code"] == "malformed_source"
        && f["source_count"] == 1));
    let quarantined = processing["quarantined_units"].as_array().unwrap();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0]["code"], "unbounded_value");
    assert_eq!(quarantined[0]["bound_category"], "MessageContent");
    assert_eq!(quarantined[0]["bound_dimension"], "StringBytes");
    assert_eq!(quarantined[0]["source_sequence"], 1);
    fs::remove_file(&source).unwrap();
    fs::remove_file(directory.join("bound.jsonl")).unwrap();
    let rejected = scan();
    assert_eq!(
        rejected["source_processing"]["parse_success_source_count"],
        0
    );
    assert_eq!(
        rejected["source_processing"]["selected_source_coverage"],
        "partial"
    );
    assert_eq!(rejected["source_processing"]["parsed_record_count"], 0);

    #[cfg(target_os = "linux")]
    {
        fs::remove_dir_all(&directory).unwrap();
        let opencode = root.join("opencode");
        fs::create_dir_all(&opencode).unwrap();
        let database = opencode.join("opencode.db");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, agent TEXT, model TEXT); CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);")
            .unwrap();
        drop(connection);
        let partial_accounting = scan();
        let processing = &partial_accounting["source_processing"];
        assert_eq!(processing["evaluation_complete_source_count"], 1);
        assert_eq!(processing["visibility_limited_source_count"], 0);
        assert_eq!(processing["accounting_partial_source_count"], 1);
        assert_eq!(processing["selected_source_coverage"], "partial");
        assert_eq!(processing["parse_error_source_count"], 0);
    }
}

#[test]
fn scan_once_reports_fixture_source_and_detection_accounting() {
    let summary = &fixture_scan().summary;
    assert_eq!(summary["event_type"], "health");
    // Copilot session events add a UC-001 hit.
    assert_eq!(summary["detection_count"], 41);
    assert_runtime_snapshot(summary);
    assert_eq!(
        summary["effective_configuration"]["local_config"]["mode"],
        "disabled"
    );
    assert_eq!(
        summary["effective_configuration"]["outputs"]["mode"],
        "legacy_default"
    );
    assert_eq!(
        summary["effective_configuration"]["outputs"]["sinks"][0]["origin_kind"],
        "legacy_default"
    );
    assert_eq!(
        summary["effective_configuration"]["rules"]["default_enabled"],
        true
    );
    assert_eq!(
        summary["effective_configuration"]["rules"]["sources"]
            .as_array()
            .unwrap()
            .len(),
        crate::default_rule_source_count()
    );
    assert_source_processing_accounting(summary);
    assert_detection_flow_accounting(summary, 41, 0);
    assert_eq!(summary["source_processing"]["selected_source_count"], 66);
    assert_eq!(summary["source_discovery"]["basis"], "current_full_scan");
    assert_eq!(
        summary["source_discovery"]["performed_for_current_scan"],
        true
    );
    assert_eq!(summary["source_discovery"]["checked_status"], "succeeded");
    assert_eq!(
        summary["source_discovery"]["first_error_category"],
        Value::Null
    );
    assert_eq!(
        summary["source_discovery"]["best_effort_fallback_used"],
        false
    );
    assert_eq!(summary["source_discovery"]["returned_source_count"], 66);
    assert_eq!(summary["source_discovery"]["operational_source_count"], 66);
    assert_eq!(
        summary["source_discovery"]["project_configuration"],
        serde_json::json!({
            "mode": "none",
            "document_attempt_count": 0,
            "document_success_count": 0,
            "document_failure_count": 0,
            "loaded_project_count": 0,
        })
    );
    assert_eq!(
        summary["diagnostic_warnings"],
        serde_json::json!([{
            "code": "source_coverage_partial",
            "classification": "coverage_limitation",
            "basis": "source_processing"
        }])
    );
    assert_eq!(
        summary["source_processing"]["selected_source_coverage"],
        "partial"
    );
    assert_eq!(
        summary["source_processing"]["accounting_partial_source_count"],
        1
    );
    assert_eq!(
        summary["source_processing"]["visibility_limited_source_count"],
        0
    );
    assert_eq!(
        summary["source_processing"]["parse_success_source_count"],
        66
    );
    assert_eq!(summary["source_processing"]["empty_source_count"], 0);
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
    // A native record counts each of its kinds once, so a Copilot assistant
    // event holding two requests adds one tool-call record.
    assert_eq!(summary["source_processing"]["parsed_record_count"], 179);
    assert_eq!(
        summary["source_processing"]["record_kind_counts"],
        serde_json::json!({
            "user_message": 32,
            "assistant_message": 29,
            "tool_call": 44,
            "tool_result": 17,
            "session_meta": 51,
            "other": 6,
        })
    );
    assert_eq!(summary["detection_flow"]["matched_rule_id_count"], 167);
    assert_eq!(summary["source_counts"]["claude.jsonl"], 3);
    assert_eq!(summary["source_counts"]["codex.jsonl"], 50);
    assert_eq!(summary["source_counts"]["codex.archived_jsonl"], 2);
    assert_eq!(summary["source_counts"]["codex.headless_jsonl"], 2);
    assert_eq!(summary["source_counts"]["openclaw.jsonl"], 2);
    assert_eq!(summary["source_counts"]["qwen.jsonl"], 2);
    assert_eq!(summary["source_counts"]["pi.jsonl"], 2);
    assert_eq!(summary["source_counts"]["opencode.sqlite"], 1);
    assert!(
        summary["source_counts"]
            .get("copilot.copilot_process_log")
            .is_none()
    );
    assert_eq!(summary["source_counts"]["copilot.jsonl"], 2);

    let events = &fixture_scan().events;
    assert_eq!(events.len(), 43);
}

#[test]
fn scan_once_writes_schema_shaped_health_jsonl() {
    let events = &fixture_scan().events;
    let validator = event_schema_validator();
    for event in events {
        assert!(
            validator.is_valid(event),
            "event failed schema validation: {}",
            event["session_id"]
                .as_str()
                .unwrap_or("<missing session_id>")
        );
        for item in event["evidence"].as_array().expect("evidence array") {
            let redacted = item["redacted_value"].as_str().expect("redacted value");
            assert!(
                item["hash"].is_string(),
                "evidence hash missing for {}",
                event["session_id"]
                    .as_str()
                    .unwrap_or("<missing session_id>")
            );
            assert!(!redacted.contains(".env"));
            assert!(!redacted.contains("darkroastcyber.io"));
            assert!(!redacted.contains("mcp-lab"));
            assert!(!redacted.contains("id_rsa"));
            assert!(!redacted.contains("ghp_1234567890abcdef1234"));
            assert!(!redacted.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ"));
            assert!(!redacted.contains("fixture_session_token_1234567890abcdef"));
        }
    }

    let event = &events[0];
    assert!(
        validator.is_valid(event),
        "health event failed schema validation"
    );
    assert_eq!(event["schema_version"], "3.0");
    assert_eq!(event["event_type"], "health");
    assert_eq!(event["severity"], "informational");
    assert_eq!(event["risk_score"], 0);
    assert_eq!(event["session_id"], "scanner");
    assert_eq!(event["component"], "scanner");
    assert_eq!(event["check_name"], "source_discovery");
    assert_eq!(event["status"], "ok");
    assert_eq!(event["telltale_version"], env!("CARGO_PKG_VERSION"));
    assert!(event["scan_duration_ms"].as_u64().is_some());
    assert_eq!(event["rule_count"], crate::default_rule_count());
    assert_eq!(event["emitted_count"], 42);
    assert_eq!(event["suppressed_count"], 0);
    assert_eq!(event["scanner_error_count"], 0);
    assert_eq!(event["threshold_config"]["low"], 20);
    assert_eq!(event["threshold_config"]["medium"], 50);
    assert_eq!(event["threshold_config"]["high"], 70);
    assert_eq!(event["threshold_config"]["critical"], 90);
    assert!(event.get("active_policy_name").is_none());
    assert!(
        event["evidence"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );
    assert_eq!(
        event["evidence"].as_array().expect("health evidence").len(),
        2
    );
    assert_eq!(event["evidence"][0]["field"], "source_inventory");
    assert_eq!(
        event["evidence"][0]["redacted_value"],
        "sources=66; client_source_kinds=9"
    );
    assert!(
        event["evidence"][0]["hash"]
            .as_str()
            .is_some_and(|hash| hash.len() == 64)
    );
    assert_eq!(event["evidence"][1]["field"], "source_inventory_change");
    assert_eq!(
        event["evidence"][1]["redacted_value"],
        "baseline=true; added=66; removed=0; unchanged=0"
    );
    assert!(
        event["evidence"][1]["hash"]
            .as_str()
            .is_some_and(|hash| hash.len() == 64)
    );
    for item in event["evidence"].as_array().expect("evidence array") {
        let redacted = item["redacted_value"].as_str().expect("redacted value");
        assert!(!redacted.contains("tests/fixtures"));
        assert!(!redacted.contains(".jsonl"));
        assert!(!redacted.contains(".sqlite"));
    }
}

#[test]
fn scan_once_can_emit_activity_events() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let summary = run_fixture_scan(&log_path, &state_path, &["--emit-activity"]);
    assert!(summary["activity_count"].as_u64().unwrap_or_default() > 0);
    assert_eq!(summary["detection_count"], 41);

    assert!(log_events(&log_path).iter().any(|event| {
        event["event_type"] == "activity"
            && event["client"] == "opencode"
            && (event["severity"] == "informational" || event["severity"] == "low")
    }));
}

#[test]
fn scan_once_can_emit_session_risk_summary_events() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--emit-session-risk-summary",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--log-path",
        ])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert_success(&output);

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert!(
        summary["session_risk_summary_count"]
            .as_u64()
            .unwrap_or_default()
            > 0
    );

    let events = log_events(&log_path);
    let summary_events = events
        .iter()
        .filter(|event| event["event_type"] == "session_risk_summary")
        .collect::<Vec<_>>();
    assert!(!summary_events.is_empty(), "session risk summary events");
    let validator = event_schema_validator();
    for summary_event in &summary_events {
        assert!(
            validator.is_valid(summary_event),
            "session_risk_summary event should match schema: {summary_event}"
        );
        let contribution_total = summary_event["risk_contributions"]
            .as_array()
            .expect("risk contributions")
            .iter()
            .map(|contribution| {
                contribution["points"]
                    .as_u64()
                    .expect("contribution points")
            })
            .sum::<u64>();
        assert_eq!(summary_event["risk_score"], contribution_total);
    }
    assert!(summary_events.iter().any(|event| {
        event["risk_score"].as_u64().unwrap_or_default() == 0
            && event["risk_contributions"]
                .as_array()
                .is_some_and(Vec::is_empty)
    }));
    let summary_event = summary_events
        .iter()
        .find(|event| event["risk_score"].as_u64().unwrap_or_default() > 0)
        .expect("positive session risk summary event");
    assert!(
        summary_event["tags"]
            .as_array()
            .expect("tags")
            .iter()
            .any(|tag| tag == "risk_summary")
    );
    assert!(
        summary_event["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .any(|item| item["field"] == "event_counts")
    );
    assert!(
        summary_event["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .any(|item| item["field"] == "risky_action_count")
    );
}

#[test]
fn scan_dry_run_session_risk_summary_does_not_write_log() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("scan-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--dry-run",
            "--emit-activity",
            "--emit-session-risk-summary",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
            "--log-path",
        ])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .output()
        .expect("run telltale");

    assert_success(&output);

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["log_path"], Value::Null);
    assert!(
        summary["session_risk_summary_count"]
            .as_u64()
            .unwrap_or_default()
            > 0
    );
    assert!(!log_path.exists(), "dry-run should not write JSONL output");
}

#[test]
fn scan_once_warns_when_a_source_has_no_tool_records() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("session_stores");
    let codex_sessions = root.join("codex/sessions");
    fs::create_dir_all(&codex_sessions).expect("codex sessions dir");
    fs::write(
        codex_sessions.join("messages-only.jsonl"),
        concat!(
            r#"{"type":"session_meta","session_id":"messages-only","timestamp":"2026-04-03T00:00:00Z","payload":{"source":"cli","model_provider":"fixture-provider","model":"fixture-model"}}"#,
            "\n",
            r#"{"type":"event_msg","timestamp":"2026-04-03T00:00:01Z","payload":{"type":"user_message","message":"Summarize the README."}}"#,
            "\n",
            r#"{"type":"event_msg","timestamp":"2026-04-03T00:00:02Z","payload":{"type":"assistant_message","message":"The README describes a synthetic fixture."}}"#,
            "\n",
        ),
    )
    .expect("message-only fixture");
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
        .arg(temp.path().join("telltale-events.jsonl"))
        .args(["--state-path"])
        .arg(temp.path().join("telltale-state.json"))
        .output()
        .expect("run telltale");

    assert_success(&output);
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(
        summary["source_processing"]["parse_success_source_count"],
        1
    );
    assert!(
        summary["diagnostic_warnings"]
            .as_array()
            .expect("warnings")
            .contains(&serde_json::json!({
                "code": "no_tool_records_observed",
                "classification": "suspicious_zero",
                "basis": "source_processing"
            })),
        "{}",
        summary["diagnostic_warnings"]
    );
}
