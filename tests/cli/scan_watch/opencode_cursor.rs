//! OpenCode cursor persistence and replay after failures.

use super::*;

#[test]
fn scan_once_persists_opencode_cursor_and_replays_recovery_after_failures() {
    let temp = tempdir().expect("tempdir");
    let secret = "SYNTHETIC-RECOVERY-SECRET";
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/event.schema.json")).unwrap();
    let validator = validator_for(&schema).unwrap();
    let rules_path = temp.path().join("recovery-rule.yaml");
    fs::write(
        &rules_path,
        r#"
title: Synthetic recovery marker
id: ad0a4a30-30a1-4404-8fa0-a2728329c9dc
name: synthetic.recovery.page_two
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection_assistant_context:
        message.assistant_text|re: 'synthetic-page-two-security-marker'
    condition: selection_assistant_context
level: high
telltale:
    category: synthetic
    score: 70
    explanation: 'Synthetic persisted recovery evidence.'
    tags: [synthetic]
"#,
    )
    .unwrap();
    let root = temp.path().join("home");
    let opencode_dir = root.join(".local/share/opencode");
    fs::create_dir_all(&opencode_dir).expect("opencode dir");
    let db_path = opencode_dir.join("opencode.db");
    let conn = Connection::open(&db_path).expect("open db");
    conn.execute_batch(
        "create table session_v2 (id text primary key, agent text, model text);
        create table session_message (
            id text primary key,
            session_id text not null,
            type text not null,
            seq integer not null,
            time_created integer not null,
            time_updated integer not null,
            data text not null
        );
        insert into session_v2 values ('session-a', null, null);",
    )
    .expect("schema");
    conn.execute(
        "insert into session_message values (?1, 'session-a', 'assistant', 1, ?2, ?2, ?3)",
        (
            "message-a",
            1_775_000_001_000_i64,
            serde_json::json!({"content": [{"type": "text", "text": format!("benign assistant response api_key={secret}")}]})
                .to_string(),
        ),
    )
    .expect("insert message");
    drop(conn);

    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let scan = || {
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
                "--emit-activity",
                "--no-local-config",
                "--install-inventory-disabled",
                "--client",
                "opencode",
                "--root",
            ])
            .arg(&root)
            .args(["--no-default-rules", "--rules"])
            .arg(&rules_path)
            .args(["--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .output()
            .expect("run telltale");
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains(secret));
        }
        if state_path.is_file() {
            assert!(!fs::read_to_string(&state_path).unwrap().contains(secret));
        }
        if log_path.is_file() {
            let persisted = fs::read_to_string(&log_path).unwrap();
            assert!(!persisted.contains(secret));
            for line in persisted.lines() {
                let event: Value = serde_json::from_str(line).unwrap();
                assert_eq!(event["schema_version"], "3.0");
                assert!(validator.is_valid(&event), "invalid Event3: {event}");
            }
        }
        output
    };
    let output = scan();

    assert_success(&output);
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["source_counts"]["opencode.sqlite"], 1);

    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).expect("state file"))
        .expect("state json");
    let cursors = state["sqlite_ingestion_cursors"]
        .as_object()
        .expect("sqlite cursors");
    assert_eq!(cursors.len(), 1);
    let cursor = cursors.values().next().expect("cursor");
    assert_eq!(cursor["table"], "session_message");
    assert_eq!(cursor["last_time_updated"], 1_775_000_001_000_i64);
    // SQLite acquisition is explicitly partial-source coverage, so it must not
    // install complete-source baseline contributions, even on successful scans.
    assert!(
        state["baseline_source_contributions"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    // Quiesced coordinated backup; all subprocesses have exited. This is a
    // same-development-revision restore, not binary downgrade qualification.
    let backup = temp.path().join("backup");
    fs::create_dir(&backup).unwrap();
    let backup_state = backup.join("state.json");
    let backup_log = backup.join("events.jsonl");
    fs::copy(&state_path, &backup_state).unwrap();
    fs::copy(&log_path, &backup_log).unwrap();
    let baseline_log = fs::read(&backup_log).unwrap();

    // Joined session context is admission scope even though mapping only
    // reads its size-bounded fields.
    let admission_writer = Connection::open(&db_path).unwrap();
    admission_writer
        .execute_batch("update session_v2 set agent=cast(zeroblob(8388609) as text);")
        .unwrap();
    let oversized = scan();
    assert!(
        oversized.status.success(),
        "source failure remains a scanner event"
    );
    let summary: Value = serde_json::from_slice(&oversized.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 1);
    assert_eq!(summary["activity_count"], 0);
    let after_admission: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    for key in [
        "sqlite_ingestion_cursors",
        "baseline_source_contributions",
        "baseline_snapshots",
    ] {
        assert_eq!(
            after_admission[key], state[key],
            "admission failure replaced {key}"
        );
    }
    let admission_log = fs::read(&log_path).unwrap();
    let errors: Vec<Value> = std::str::from_utf8(&admission_log[baseline_log.len()..])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        errors
            .iter()
            .any(|event| event["event_type"] == "scanner_error")
    );
    assert!(
        !errors
            .iter()
            .any(|event| event["event_type"] == "activity" || event["event_type"] == "detection")
    );
    // Repair and restart through a new process; keep the existing test's schema.
    admission_writer
        .execute_batch("update session_v2 set agent=null")
        .unwrap();
    drop(admission_writer);
    assert!(scan().status.success());
    let state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();

    let mut writer = Connection::open(&db_path).unwrap();
    let tx = writer.transaction().unwrap();
    for i in 0..5000 {
        tx.execute("insert into session_message values (?1,'session-a','assistant',?2,1775000002000,1775000002000,'{\"content\":[{\"type\":\"text\",\"text\":\"synthetic recovery\"}]}')", rusqlite::params![format!("extra-{i}"), i + 2]).unwrap();
    }
    tx.commit().unwrap();
    writer
        .execute(
            "update session_message set data=?1 where id='extra-0'",
            [serde_json::json!({"content": [{"type": "text", "text": format!("synthetic-page-two-security-marker api_key={secret}")}]}).to_string()],
        )
        .unwrap();
    writer
        .execute(
            "update session_message set data=?1 where id='extra-4999'",
            [
                serde_json::json!({"content": [{"type": "text", "text": format!("synthetic-page-two-security-marker api_key={secret}")}]})
                    .to_string(),
            ],
        )
        .unwrap();
    writer
        .execute(
            "update session_message set time_updated='invalid' where id='extra-4999'",
            [],
        )
        .unwrap();
    let malformed = scan();
    assert!(
        malformed.status.success(),
        "source errors remain scanner events"
    );
    let summary: Value = serde_json::from_slice(&malformed.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 1);
    let after_error: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    for key in [
        "sqlite_ingestion_cursors",
        "baseline_source_contributions",
        "baseline_snapshots",
    ] {
        assert_eq!(
            after_error[key], state[key],
            "partial source committed {key}"
        );
    }
    assert_eq!(summary["activity_count"], 0);
    let failed_log = fs::read(&log_path).unwrap();
    assert!(failed_log.starts_with(&baseline_log));
    let late_events = std::str::from_utf8(&failed_log[baseline_log.len()..])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        late_events
            .iter()
            .any(|event| event["event_type"] == "scanner_error")
    );
    assert!(
        !late_events.iter().any(|event| {
            event["event_type"] == "detection" || event["event_type"] == "activity"
        })
    );
    writer
        .execute(
            "update session_message set time_updated=1775000002000 where id='extra-4999'",
            [],
        )
        .unwrap();
    let before_output_failure = fs::read(&state_path).unwrap();
    // Valid paths pass preflight. JSONL takes this advisory lock only when
    // emitting nonempty output, after acquisition and atomic state preparation.
    let log_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(log_path.with_file_name("telltale-events.jsonl.lock"))
        .expect("existing JSONL sidecar");
    fs4::FileExt::lock(&log_lock).expect("hold exclusive JSONL lock before scan");
    let failed = scan();
    assert!(!failed.status.success());
    assert!(
        failed.stdout.is_empty(),
        "failed emission must not return a summary"
    );
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("resource busy; retry later"),
        "expected sink lock contention, stderr: {}",
        String::from_utf8_lossy(&failed.stderr)
    );
    assert_eq!(fs::read(&state_path).unwrap(), before_output_failure);
    assert_eq!(fs::read(&log_path).unwrap(), failed_log);
    fs4::FileExt::unlock(&log_lock).unwrap();
    drop(log_lock);
    let restarted = scan();
    assert!(
        restarted.status.success(),
        "{}",
        String::from_utf8_lossy(&restarted.stderr)
    );
    let summary: Value = serde_json::from_slice(&restarted.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parsed_record_count"], 5001);
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
    let events: Vec<Value> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let detections = events
        .iter()
        .filter(|event| {
            event["event_type"] == "detection"
                && event["client"] == "opencode"
                && event["session_id"] == "session-a"
                && event["rule_ids"].as_array().is_some_and(|ids| {
                    ids.contains(&Value::String("synthetic.recovery.page_two".to_owned()))
                })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        detections.len(),
        1,
        "recovery detection must persist exactly once"
    );
    assert_eq!(
        detections[0]["timeline_anchors"].as_array().unwrap().len(),
        2,
        "both early and late matching messages must survive recovery"
    );
    let recovered_activities = events
        .iter()
        .filter(|event| event["event_type"] == "activity")
        .count();
    assert_eq!(
        recovered_activities, 2,
        "baseline and recovery activity must persist"
    );
    let recovered_log = fs::read(&log_path).unwrap();
    assert!(recovered_log.starts_with(&failed_log));
    let recovered: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(
        recovered["sqlite_ingestion_cursors"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()["last_time_updated"],
        1_775_000_002_000_i64
    );
    let repeated = scan();
    assert!(repeated.status.success());
    let summary: Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
    assert_eq!(
        fs::read(&log_path).unwrap(),
        recovered_log,
        "restart duplicated events"
    );

    // Preserve the post-recovery set before restoring both baseline artifacts.
    // The source remains ahead of the restored cursor and is replayed by the
    // exact same binary, without deleting state or using backfill.
    let quarantine = temp.path().join("post-recovery");
    fs::create_dir(&quarantine).unwrap();
    fs::copy(&state_path, quarantine.join("state.json")).unwrap();
    fs::copy(&log_path, quarantine.join("events.jsonl")).unwrap();
    fs::copy(&backup_state, &state_path).unwrap();
    fs::copy(&backup_log, &log_path).unwrap();
    assert_eq!(
        fs::read(&state_path).unwrap(),
        fs::read(&backup_state).unwrap()
    );
    assert_eq!(fs::read(&log_path).unwrap(), baseline_log);
    let restored = scan();
    assert!(restored.status.success());
    let summary: Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(summary["source_processing"]["parsed_record_count"], 5001);
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
    let restored_state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    let restored_cursors = restored_state["sqlite_ingestion_cursors"]
        .as_object()
        .unwrap();
    let recovered_cursors = recovered["sqlite_ingestion_cursors"].as_object().unwrap();
    assert_eq!(restored_cursors.len(), recovered_cursors.len());
    for (coordinate, cursor) in recovered_cursors {
        // Observation time is deliberately refreshed by the replay subprocess.
        for key in [
            "client",
            "source_id",
            "source_instance_id",
            "table",
            "last_time_updated",
        ] {
            assert_eq!(restored_cursors[coordinate][key], cursor[key]);
        }
    }
    assert_eq!(
        restored_state["baseline_source_contributions"],
        recovered["baseline_source_contributions"]
    );
    let restored_log = fs::read(&log_path).unwrap();
    assert!(restored_log.starts_with(&baseline_log));
    let replayed_events = std::str::from_utf8(&restored_log[baseline_log.len()..])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let replayed_detections = replayed_events
        .iter()
        .filter(|event| event["event_type"] == "detection")
        .collect::<Vec<_>>();
    assert_eq!(replayed_detections.len(), 1);
    assert_eq!(
        replayed_events
            .iter()
            .filter(|event| event["event_type"] == "activity")
            .count(),
        1
    );
    for key in [
        "rule_ids",
        "session_id",
        "risk_score",
        "evidence",
        "timeline_anchors",
    ] {
        assert_eq!(
            replayed_detections[0][key], detections[0][key],
            "restore lost detection {key}"
        );
    }
    assert!(scan().status.success());
    assert_eq!(
        fs::read(&log_path).unwrap(),
        restored_log,
        "restored restart duplicated events"
    );
}
