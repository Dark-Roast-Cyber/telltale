//! Source admission limits: deferral, readmission and limit failures.

use super::*;

#[test]
fn production_jsonl_cli_limit_failure_retains_baseline_and_recovers() {
    use std::io::Write;
    let temp = tempdir().unwrap();
    let root = temp.path().join("stores");
    let directory = root.join("codex/sessions");
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("synthetic.jsonl");
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let first = "{\"type\":\"user\",\"session_id\":\"synthetic\",\"content\":\"synthetic first api_key=SYNTHETIC-WORKLOAD-SECRET\"}\n";
    let second =
        "{\"type\":\"user\",\"session_id\":\"synthetic\",\"content\":\"synthetic recovered\"}\n";
    fs::write(&source, first).unwrap();
    #[cfg(target_os = "linux")]
    let measurements =
        std::cell::RefCell::new(workload::Measurements::new("source-atomic-restart"));
    let scan = || {
        let started = Instant::now();
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .env_clear()
            .env("HOME", temp.path())
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--emit-activity",
                "--install-inventory-disabled",
                "--client",
                "codex",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state);
        #[cfg(target_os = "linux")]
        let output = measurements.borrow_mut().run(&mut command);
        #[cfg(not(target_os = "linux"))]
        let output = command.output().unwrap();
        #[cfg(target_os = "linux")]
        {
            let mut measurements = measurements.borrow_mut();
            let stage = match measurements.sample_count() {
                0 => "cold-state",
                1..=5 => "warm-restart",
                6 => "source-saturated",
                7 => "repaired-restart",
                _ => "repeated-restart",
            };
            measurements.sample(stage, started.elapsed(), &state, &log);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = started;
        for bytes in [&output.stdout, &output.stderr] {
            assert!(
                !String::from_utf8_lossy(bytes).contains("SYNTHETIC-WORKLOAD-SECRET"),
                "controlled marker leaked in CLI output"
            );
        }
        for path in [&state, &log] {
            if path.exists() {
                assert!(
                    !fs::read_to_string(path)
                        .unwrap()
                        .contains("SYNTHETIC-WORKLOAD-SECRET"),
                    "controlled marker leaked in persisted output"
                );
            }
        }
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary = serde_json::from_slice::<Value>(&output.stdout).unwrap();
        #[cfg(target_os = "linux")]
        measurements.borrow_mut().source_counts(&summary);
        summary
    };
    let cold = scan();
    assert_eq!(cold["source_processing"]["parse_success_source_count"], 1);
    assert!(cold["activity_count"].as_u64().unwrap() > 0);
    assert!(cold["emitted_count"].as_u64().unwrap() > 0);
    let before: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for _ in 0..5 {
        let warm = scan();
        assert_eq!(
            warm["emitted_count"], 0,
            "warm restart duplicated activity promotion"
        );
        let warm_state = serde_json::from_slice::<Value>(&fs::read(&state).unwrap()).unwrap();
        for key in [
            "baseline_snapshots",
            "baseline_source_contributions",
            "sqlite_ingestion_cursors",
        ] {
            assert_eq!(before[key], warm_state[key], "warm restart advanced {key}");
        }
    }
    let offset = fs::metadata(&log).unwrap().len() as usize;
    let mut file = fs::File::create(&source).unwrap();
    file.write_all(first.as_bytes()).unwrap();
    file.write_all(second.as_bytes()).unwrap();
    // More records than are read of a source.
    file.write_all(&b"{}\n".repeat(100_000)).unwrap();
    let failed = scan();
    assert_eq!(failed["source_processing"]["parse_error_source_count"], 1);
    assert_eq!(failed["source_processing"]["parsed_record_count"], 0);
    assert_eq!(failed["activity_count"], 0);
    let after: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for key in [
        "baseline_snapshots",
        "baseline_source_contributions",
        "sqlite_ingestion_cursors",
    ] {
        assert_eq!(before[key], after[key], "failed admission advanced {key}");
    }
    let persisted = fs::read_to_string(&log).unwrap();
    let late = persisted[offset..]
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        failed["source_processing"]["failures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|failure| failure["acquisition_code"] == "source_limit_exceeded")
    );
    assert!(
        late.iter()
            .any(|event| event["event_type"] == "scanner_error")
    );
    assert!(
        !late
            .iter()
            .any(|event| event["event_type"] == "detection" || event["event_type"] == "activity")
    );
    fs::write(&source, format!("{first}{second}")).unwrap();
    let recovered = scan();
    assert_eq!(
        recovered["source_processing"]["parse_success_source_count"],
        1
    );
    assert_eq!(recovered["source_processing"]["parsed_record_count"], 2);
    assert!(recovered["activity_count"].as_u64().unwrap() > 0);
    assert!(recovered["emitted_count"].as_u64().unwrap() > 0);
    assert_eq!(
        recovered["source_processing"]["parse_error_source_count"],
        0
    );
    let recovered_state: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_ne!(
        before["baseline_source_contributions"],
        recovered_state["baseline_source_contributions"]
    );
    let repeated = scan();
    assert_eq!(repeated["source_processing"]["parse_error_source_count"], 0);
    assert_eq!(
        repeated["emitted_count"], 0,
        "repeated restart duplicated activity promotion"
    );
    let repeated_state: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(
        recovered_state["baseline_snapshots"],
        repeated_state["baseline_snapshots"]
    );
    #[cfg(target_os = "linux")]
    measurements.borrow().finish(&[first.as_bytes(), second.as_bytes(), &vec![b' '; 8 * 1024 * 1024 + 1]], "source-sequence-input-bytes; concatenation/repetition order defined by case generator",
        serde_json::json!({"command": "scan --once --allow-fixtures --no-local-config --emit-activity --install-inventory-disabled --client codex --root <isolated> --log-path <isolated> --state-path <isolated>", "rules": "compiled defaults", "sequence": "cold state, five warm restarts, oversized record, repaired restart, repeated restart", "source_limit_bytes": 8 * 1024 * 1024, "cold_os_cache": false}),
        serde_json::json!({"outbox": null, "queue": null, "source_atomic_recovery_assertions": "passed"}));
}

#[cfg(target_os = "linux")]
#[test]
fn scan_once_sqlite_admission_failure_does_not_block_valid_source() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("synthetic-home");
    let opencode = root.join("opencode");
    let codex = root.join("codex/sessions/2026/05");
    fs::create_dir_all(&opencode).unwrap();
    fs::create_dir_all(&codex).unwrap();
    let marker = "SYNTHETIC-ADMISSION-PRIVATE-MARKER";
    let conn = Connection::open(opencode.join("opencode.db")).unwrap();
    conn.execute_batch("create table message(id text,session_id text,data text,unknown blob); insert into message values('m','s','{}',zeroblob(8388609));").unwrap();
    fs::write(codex.join("valid.jsonl"), format!("{}\n{}\n",
        serde_json::json!({"type":"session_meta","session_id":"synthetic-valid-session","timestamp":"2026-05-17T10:00:00Z","payload":{"source":"cli","model_provider":"openai","agent_nickname":"synthetic","model":"o3"}}),
        serde_json::json!({"type":"event_msg","timestamp":"2026-05-17T10:00:01Z","payload":{"type":"user_message","message":format!("Inspect synthetic files api_key={marker}")}}))).unwrap();
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .env("HOME", &root)
        .env("XDG_CONFIG_HOME", root.join(".config"))
        .env("XDG_DATA_HOME", root.join(".local/share"))
        .env("XDG_STATE_HOME", root.join(".local/state"))
        .env("XDG_CACHE_HOME", root.join(".cache"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--no-local-config",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(&root)
        .args(["--log-path"])
        .arg(&log)
        .args(["--state-path"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 1);
    assert!(
        summary["source_processing"]["parsed_record_count"]
            .as_u64()
            .unwrap()
            > 0
    );
    let saved: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert!(
        saved["sqlite_ingestion_cursors"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    assert!(
        saved["baseline_source_contributions"]
            .as_object()
            .unwrap()
            .values()
            .any(|entry| entry["source_id"] == "codex.sessions")
    );
    let persisted = fs::read_to_string(&log).unwrap();
    let events: Vec<Value> = persisted
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|event| event["event_type"] == "scanner_error" && event["client"] == "opencode")
    );
    assert!(
        events
            .iter()
            .any(|event| event["event_type"] == "activity" && event["client"] == "codex")
    );
    for text in [
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        persisted,
        fs::read_to_string(state).unwrap(),
    ] {
        assert!(!text.contains(marker));
        assert!(!text.contains("admission_unknown"));
    }
}

/// Two Codex sessions, each with one detection; only the larger one is over
/// the size of the original fixture. Returns (large path, small size, large size).
fn admission_store(root: &Path, large_store: &str) -> (std::path::PathBuf, u64, u64) {
    let sessions = root.join("codex/sessions/2026/04");
    fs::create_dir_all(&sessions).expect("codex sessions dir");
    let fixture = UC001_POSITIVE;
    let small = sessions.join("b-small.jsonl");
    fs::write(&small, fixture).expect("small session");
    let large_dir = root.join("codex").join(large_store);
    fs::create_dir_all(&large_dir).expect("large session dir");
    let large = large_dir.join("a-large.jsonl");
    fs::write(
        &large,
        format!("{}{}", fixture.replace("uc001", "uc002"), "\n".repeat(100)),
    )
    .expect("large session");
    let size = |path: &Path| fs::metadata(path).expect("session size").len();
    let large_size = size(&large);
    (large, size(&small), large_size)
}

/// `scan.max_source_bytes` defers a JSONL source over the limit before it is
/// read, reports that without counting it as a parse failure, leaves its
/// state alone, and a later scan without the limit reads it whole.
#[test]
fn scan_admission_limit_defers_large_jsonl_sources_and_readmits_them_whole() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    let (_, small_bytes, large_bytes) = admission_store(&root, "archived_sessions");
    let config_root = temp.path().join("config");
    fs::create_dir_all(&config_root).expect("config root");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let scan = |extra: &[&str], success| {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .env("HOME", temp.path())
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--emit-activity",
                "--install-inventory-disabled",
                "--fail-on-source-errors",
                "--client",
                "codex",
                "--config-dir",
            ])
            .arg(&config_root)
            .arg("--root")
            .arg(&root)
            .arg("--log-path")
            .arg(&log_path)
            .arg("--state-path")
            .arg(&state_path)
            .args(extra)
            .output()
            .expect("run telltale scan");
        assert_eq!(
            output.status.success(),
            success,
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("a-large"), "summary names a path");
        serde_json::from_str::<Value>(&stdout).expect("scan summary")
    };
    let events = || {
        fs::read_to_string(&log_path)
            .expect("event log")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
            .collect::<Vec<_>>()
    };
    let contributions = || {
        serde_json::from_slice::<Value>(&fs::read(&state_path).expect("state")).expect("state json")
            ["baseline_source_contributions"]
            .clone()
    };
    // A current source exactly at the limit is admitted; the larger archived
    // source uses the same whole-file reader and is deferred.
    admission_settings(&config_root, Some(small_bytes));
    let limited = scan(&[], true);
    let processing = &limited["source_processing"];
    assert_eq!(processing["selected_source_count"], 2);
    assert_eq!(processing["parse_success_source_count"], 1);
    assert_eq!(processing["parse_error_source_count"], 0);
    assert_eq!(processing["failures"], serde_json::json!([]));
    assert_eq!(
        processing["admission"],
        serde_json::json!({
            "max_source_bytes": small_bytes,
            "deferred_source_count": 1,
            "deferred_reason": "source_size_over_limit",
            "deferred_bytes": large_bytes,
            "largest_deferred_bytes": large_bytes,
        })
    );
    assert_eq!(processing["selected_source_coverage"], "partial");
    let codes = warning_codes(&limited);
    assert!(
        codes.contains(&"source_admission_deferred".to_string()),
        "{codes:?}"
    );
    assert_eq!(limited["detection_flow"]["emitted_detection_count"], 1);
    let admitted_contributions = contributions();
    assert_eq!(
        admitted_contributions
            .as_object()
            .expect("contributions")
            .len(),
        1
    );

    // Every source deferred: not an outage, not a suspicious zero, and the
    // counts form keeps the admission section.
    admission_settings(&config_root, Some(small_bytes - 1));
    let deferred = scan(&["--summary", "counts"], true);
    let processing = &deferred["source_processing"];
    assert_eq!(processing["selected_source_count"], 2);
    assert_eq!(processing["parse_success_source_count"], 0);
    assert_eq!(processing["parse_error_source_count"], 0);
    assert_eq!(processing["admission"]["deferred_source_count"], 2);
    assert_eq!(
        processing["admission"]["deferred_bytes"],
        small_bytes + large_bytes
    );
    let codes = warning_codes(&deferred);
    for absent in [
        "all_selected_sources_parse_failed_or_empty",
        "selected_sources_produced_no_records",
    ] {
        assert!(!codes.contains(&absent.to_string()), "{codes:?}");
    }
    assert_eq!(deferred["detection_flow"]["emitted_detection_count"], 0);
    assert_eq!(contributions(), admitted_contributions);

    // Without the limit both are read whole: the deferred source's detection
    // is emitted now, and the other is deduplicated as usual.
    admission_settings(&config_root, None);
    let readmitted = scan(&[], true);
    let processing = &readmitted["source_processing"];
    assert!(processing.get("admission").is_none());
    assert_eq!(processing["parse_success_source_count"], 2);
    assert_eq!(processing["selected_source_coverage"], "complete");
    assert_eq!(readmitted["detection_flow"]["emitted_detection_count"], 1);
    assert_eq!(
        readmitted["detection_flow"]["state_deduplicated_detection_count"],
        1
    );
    assert_eq!(contributions().as_object().expect("contributions").len(), 2);
    assert!(events().iter().all(|event| {
        event["event_type"] != "scanner_error" && event["event_type"] != "operational_alert"
    }));

    // One attempted file fails, but the deferred file's status is unknown.
    // The source error remains visible and makes --fail-on-source-errors fail.
    admission_settings(&config_root, Some(small_bytes));
    fs::write(
        root.join("codex/sessions/2026/04/b-small.jsonl"),
        "invalid JSON\n",
    )
    .expect("malformed session");
    let mixed = scan(&[], false);
    assert_eq!(mixed["source_processing"]["parse_error_source_count"], 1);
    assert_eq!(
        mixed["source_processing"]["admission"]["deferred_source_count"],
        1
    );
    let events = events();
    assert!(
        events
            .iter()
            .any(|event| event["event_type"] == "scanner_error")
    );
    assert!(!events.iter().any(|event| {
        event["event_type"] == "operational_alert"
            && event["evidence"][0]["redacted_value"] == "source_parse_outage"
    }));
}

/// `watch` applies the same limit to its full and targeted scans, keeps a
/// deferred source in its index, and reads it once a change brings it under
/// the limit.
#[test]
fn watch_admission_limit_defers_then_readmits_a_changed_source() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    let (large, small_bytes, _) = admission_store(&root, "sessions/2026/04");
    let config_root = temp.path().join("config");
    admission_settings(&config_root, Some(small_bytes));
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");

    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_clear()
        .env("HOME", temp.path())
        .args([
            "watch",
            "--initial-scan",
            "--allow-fixtures",
            "--install-inventory-disabled",
            "--client",
            "codex",
            "--iterations",
            "1",
            "--debounce-ms",
            "100",
            "--min-scan-interval-ms",
            "0",
            "--config-dir",
        ])
        .arg(&config_root)
        .arg("--root")
        .arg(&root)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(&state_path);
    let watch = WatchProcess::spawn(command);

    // Remove only the trailing blank lines. The complete session remains
    // readable throughout the change, even if watch scans immediately.
    fs::OpenOptions::new()
        .write(true)
        .open(&large)
        .expect("open deferred session")
        .set_len(small_bytes)
        .expect("shrink deferred session");
    let summaries = watch.wait_for_exit(Duration::from_secs(60));
    assert_eq!(summaries.len(), 2, "{summaries:?}");

    let initial = &summaries[0]["source_processing"];
    assert_eq!(initial["selected_source_count"], 2);
    assert_eq!(initial["parse_success_source_count"], 1);
    assert_eq!(initial["admission"]["deferred_source_count"], 1);
    assert_eq!(summaries[0]["detection_flow"]["emitted_detection_count"], 1);

    let changed = &summaries[1];
    assert_eq!(
        changed["source_processing"]["admission"]["deferred_source_count"],
        0
    );
    let parsed = changed["source_processing"]["parse_success_source_count"].as_u64();
    let expected = match changed["source_discovery"]["basis"].as_str() {
        Some("watch_source_index_snapshot") => 1..=1,
        // A notification that comes late can name the other session too.
        Some("current_full_scan") if cfg!(windows) => 1..=2,
        other => panic!("unexpected watch discovery basis: {other:?}"),
    };
    assert!(
        parsed.is_some_and(|parsed| expected.contains(&parsed)),
        "{changed}"
    );
    assert_eq!(
        changed["source_processing"]["selected_source_coverage"],
        "complete"
    );
    assert_eq!(changed["detection_flow"]["emitted_detection_count"], 1);
}

/// A deferred source is known once it was looked at: it neither withholds the
/// health event for a new session nor makes other files start a scan, also after
/// it grew. Every scan that looks at all sources still counts it as deferred.
#[test]
fn watch_counts_a_deferred_source_without_scanning_for_it() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    let (large, small_bytes, _) = admission_store(&root, "sessions/2026/04");
    let config_root = temp.path().join("config");
    admission_settings(&config_root, Some(small_bytes));
    let log_path = temp.path().join("events.jsonl");
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .args(["watch", "--initial-scan", "--allow-fixtures"])
        .args(["--install-inventory-disabled", "--client", "codex"])
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .arg("--config-dir")
        .arg(&config_root)
        .arg("--root")
        .arg(&root)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.path().join("state.json"));
    let mut watch = WatchProcess::spawn(command);
    let deferred =
        |scan: &Value| scan["source_processing"]["admission"]["deferred_source_count"].as_u64();
    let health = || {
        let events = log_events(&log_path);
        let health = events.iter().filter(|e| e["event_type"] == "health");
        health.count()
    };
    let scan = watch.next_summary(Duration::from_secs(60));
    assert_eq!(deferred(&scan), Some(1), "{scan}");
    let before = health();
    let sessions = root.join("codex/sessions/2026/04");
    let new = UC001_POSITIVE.replace("uc001", "uc003");
    fs::write(sessions.join("c-new.jsonl"), new).unwrap();
    let scan = watch.next_summary(Duration::from_secs(60));
    assert_eq!(deferred(&scan), Some(1), "{scan}");
    assert_eq!(health(), before + 1, "the inventory changed");

    let mut file = fs::OpenOptions::new().append(true).open(&large).unwrap();
    file.write_all(b"\n\n").unwrap();
    drop(file);
    while watch.summaries.recv_timeout(Duration::from_secs(2)).is_ok() {}
    fs::write(sessions.join("notes.txt"), "synthetic").unwrap();
    let further = watch.summaries.recv_timeout(Duration::from_secs(2));
    assert!(further.is_err(), "{further:?}");
}
