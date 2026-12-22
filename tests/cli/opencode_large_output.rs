use super::*;
use rusqlite::Connection;

#[test]
fn opencode_large_output_wal_restart_and_persistence_recovery() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("data");
    fs::create_dir_all(root.join("opencode")).unwrap();
    let database = root.join("opencode/opencode.db");
    let writer = Connection::open(&database).unwrap();
    writer
        .execute_batch(
            "pragma journal_mode=WAL; pragma wal_autocheckpoint=0;
        create table session_v2 (id text primary key, agent text, model text);
        create table session_message (id text primary key, session_id text, type text, seq integer,
            time_created integer, time_updated integer, data text);",
        )
        .unwrap();
    let rules = temp.path().join("rules.yaml");
    fs::write(
        &rules,
        r#"
title: Synthetic output suffix
id: 6b8c7500-2933-4afa-89f8-d94d57203e16
name: synthetic.output.suffix
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection_tool_result:
        tool.result|re: 'synthetic-output-suffix-marker'
    condition: selection_tool_result
level: high
telltale:
    category: synthetic
    score: 70
    explanation: 'Synthetic test.'
    tags: [synthetic]
---
title: Second synthetic output attribution
id: a9d01418-24eb-4de6-8623-52fe62a57cb8
name: synthetic.output.second
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection_tool_result:
        tool.result|re: 'synthetic-output-suffix-marker'
    condition: selection_tool_result
level: high
telltale:
    category: synthetic
    score: 10
    explanation: 'Synthetic repeated evidence material.'
    tags: [synthetic]
"#,
    )
    .unwrap();
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let secret = "SYNTHETIC-OUTPUT-SECRET";
    let output = format!(
        "api_key={secret}\n{}\nsynthetic-output-suffix-marker api_key={secret}",
        "compiler diagnostic\n".repeat(2500)
    );
    let tool = |id: &str, name: &str, input: Value, output: &str| {
        serde_json::json!({"content":[{"type":"tool","id":id,"name":name,"state":{"status":"completed",
            "input":input,"content":[{"type":"text","text":output}]}}]})
        .to_string()
    };
    let data = |output: &str| {
        tool(
            "call",
            "bash",
            serde_json::json!({"command":"cargo check"}),
            output,
        )
    };
    // `seq` doubles as the row's source sequence.
    let insert_row = |id: &str, session: &str, seq: i64, time: i64, data: String| {
        writer
            .execute(
                "insert into session_message values (?1,?2,'assistant',?3,?4,?4,?5)",
                rusqlite::params![id, session, seq, time, data],
            )
            .unwrap();
    };
    let insert = |id: &str, session: &str, seq: i64, time: i64, text: &str| {
        insert_row(id, session, seq, time, data(text));
    };
    insert("first", "session-first", 1, 1_775_000_000_000, &output);
    let patch = format!(
        "*** Begin Patch\n*** Add File: synthetic.txt\n{}*** End Patch\n",
        "+synthetic authored text\n".repeat(400)
    );
    insert_row(
        "patch",
        "session-first",
        2,
        1_775_000_000_000,
        tool(
            "patch",
            "apply_patch",
            serde_json::json!({"patchText":patch}),
            "ok",
        ),
    );
    assert!(database.with_extension("db-wal").is_file());
    let scan = || {
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .current_dir(temp.path())
            .args([
                "scan",
                "--once",
                "--client",
                "opencode",
                "--no-local-config",
                "--emit-activity",
                "--install-inventory-disabled",
                "--root",
            ])
            .arg(&root)
            .args(["--no-default-rules", "--rules"])
            .arg(&rules)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .output()
            .unwrap()
    };
    let successful = || {
        let result = scan();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(summary["source_counts"]["opencode.sqlite"], 1);
        summary
    };
    let cursor = || {
        let saved: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        let mut cursors = saved["sqlite_ingestion_cursors"].clone();
        for value in cursors.as_object_mut().unwrap().values_mut() {
            value.as_object_mut().unwrap().remove("observed_at_unix_ms");
        }
        cursors
    };
    let first = successful();
    assert_eq!(first["source_processing"]["parse_error_source_count"], 0);
    assert_eq!(first["source_processing"]["parsed_record_count"], 6);
    let first_log = fs::read(&log).unwrap();
    let first_state = fs::read(&state).unwrap();
    let first_cursor = cursor();
    let events: Vec<Value> = std::str::from_utf8(&first_log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let detection = events
        .iter()
        .find(|event| event["event_type"] == "detection")
        .expect("suffix beyond 4096 was evaluated");
    for id in ["synthetic.output.suffix", "synthetic.output.second"] {
        assert!(
            detection["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule_id"] == id && e["hash"] == evidence_hash(&output))
        );
    }
    assert!(
        detection["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["hash"] == evidence_hash(&output))
    );
    for event in &events {
        assert!(event_schema_validator().is_valid(event));
    }
    for bytes in [&first_log, &first_state] {
        assert!(!String::from_utf8_lossy(bytes).contains(secret));
    }
    assert_eq!(successful()["emitted_count"], 0);
    // Full scan --once refreshes observation times by existing policy. Its
    // persisted cursor coordinate, dedup sets and baseline material must stay
    // unchanged; this does not claim byte-identical state files.
    let stable_state = |bytes: &[u8]| {
        let mut saved: Value = serde_json::from_slice(bytes).unwrap();
        for (key, timestamp) in [
            ("sqlite_ingestion_cursors", "observed_at_unix_ms"),
            ("source_observations", "last_seen_unix_ms"),
        ] {
            for value in saved[key].as_object_mut().unwrap().values_mut() {
                value.as_object_mut().unwrap().remove(timestamp);
            }
        }
        saved
    };
    let repeated_state = fs::read(&state).unwrap();
    assert_eq!(stable_state(&repeated_state), stable_state(&first_state));
    assert_eq!(cursor(), first_cursor);
    assert_eq!(fs::read(&log).unwrap(), first_log);

    // The writer remains open: every committed append is in the WAL. Every scan
    // is a fresh process and must recover from the last durably saved cursor.
    insert("second", "session-second", 3, 1_775_000_100_000, &output);
    let parked_log = temp.path().join("parked.jsonl");
    fs::rename(&log, &parked_log).unwrap();
    fs::create_dir(&log).unwrap();
    assert!(
        !scan().status.success(),
        "unpersisted detection may not commit state"
    );
    assert_eq!(fs::read(&state).unwrap(), repeated_state);
    fs::remove_dir(&log).unwrap();
    fs::rename(&parked_log, &log).unwrap();
    let recovered = successful();
    assert_eq!(
        recovered["source_processing"]["parse_error_source_count"],
        0
    );
    assert_ne!(cursor(), first_cursor);
    let recovered_log = fs::read(&log).unwrap();
    assert!(recovered_log.starts_with(&first_log));
    assert_eq!(successful()["emitted_count"], 0);
    assert_eq!(fs::read(&log).unwrap(), recovered_log);

    let recovered_cursor = cursor();
    insert(
        "oversized",
        "session-third",
        4,
        1_775_000_200_000,
        &"x".repeat(65_537),
    );
    // An output over its budget is replaced, not a source failure: the row is
    // evaluated, reported by coordinates, and the cursor moves past it.
    let before = fs::read(&log).unwrap();
    let bounded = successful();
    let processing = &bounded["source_processing"];
    assert_eq!(processing["parse_error_source_count"], 0);
    assert_eq!(processing["selected_source_coverage"], "partial");
    let unit = serde_json::json!([{
        "source": "opencode.sqlite",
        "session_id": "session-third",
        "native_id": "oversized",
        "source_sequence": 4,
        "target": "result",
        "dimension": "string_bytes",
    }]);
    assert_eq!(processing["bounded_value_unit_count"], 1);
    assert_eq!(processing["bounded_value_units"], unit);
    let bounded_cursor = cursor();
    assert_ne!(bounded_cursor, recovered_cursor);
    let appended = fs::read(&log).unwrap()[before.len()..].to_vec();
    let errors = std::str::from_utf8(&appended)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["event_type"] == "scanner_error")
        .collect::<Vec<_>>();
    assert_eq!(errors.len(), 1);
    assert!(
        errors[0]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|evidence| evidence["field"] == "error"
                && evidence["redacted_value"] == "canonical_values_bounded")
    );
    // A restarted scan re-reads the row in its resume overlap: the summary
    // lists it again, but nothing is emitted twice and the cursor holds.
    let bounded_log = fs::read(&log).unwrap();
    let again = successful();
    assert_eq!(again["emitted_count"], 0);
    assert_eq!(again["source_processing"]["bounded_value_units"], unit);
    assert_eq!(cursor(), bounded_cursor);
    assert_eq!(fs::read(&log).unwrap(), bounded_log);
    writer
        .execute(
            "update session_message set data=?1 where id='oversized'",
            [data(&output)],
        )
        .unwrap();
    let repaired = successful();
    assert_eq!(repaired["source_processing"]["parse_error_source_count"], 0);
    // The repaired row is re-read in the resume overlap, so the cursor holds,
    // and is now evaluated whole: no replaced value, and its result yields
    // the detection the replaced value could not.
    assert_eq!(repaired["source_processing"]["bounded_value_unit_count"], 0);
    assert_eq!(
        repaired["source_processing"]["bounded_value_units"],
        serde_json::json!([])
    );
    assert_eq!(cursor(), bounded_cursor);
    let repaired_log = fs::read(&log).unwrap();
    assert!(repaired_log.starts_with(&bounded_log));
    let appended = std::str::from_utf8(&repaired_log[bounded_log.len()..])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    // The session's activity aggregate changes with its now-whole result and
    // is re-emitted beside the detection.
    let (activity, detections): (Vec<_>, Vec<_>) = appended
        .iter()
        .partition(|event| event["event_type"] == "activity");
    assert_eq!(activity.len(), 1);
    let [detection] = detections.as_slice() else {
        panic!("expected one new detection, got {}", detections.len())
    };
    assert_eq!(detection["event_type"], "detection");
    assert_eq!(detection["session_id"], "session-third");
    assert_eq!(
        detection["rule_ids"],
        serde_json::json!(["synthetic.output.second", "synthetic.output.suffix"])
    );
    assert!(!String::from_utf8_lossy(&repaired_log).contains(secret));
    assert_eq!(successful()["emitted_count"], 0);
    assert_eq!(fs::read(&log).unwrap(), repaired_log);
}
