//! A Codex user prompt stored as many small `input_text` parts, through the
//! scan binary and transcript export: it is detected and exported like the
//! same text stored in one part. Records are synthetic.

use super::*;

const ONE_PART: &str = "01a10000-0000-7000-8000-0000000000e1";
const MANY_PARTS: &str = "01a10000-0000-7000-8000-0000000000e2";
const RULES: &str = r#"title: Synthetic Codex user prompt marker
id: 6f0c2d4e-8a1b-4c3d-9e5f-7a6b5c4d3e2f
name: synthetic.codex.user_prompt
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection:
        - message.user_text|re: 'synthetic-codex-many-part-marker'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 3
    explanation: 'Synthetic test.'
    tags: [synthetic]
"#;

/// 111 parts of 26,183 bytes in all, the longest 3,123 bytes, with the marker
/// inside part 55.
fn prompt_parts() -> Vec<String> {
    (0..111)
        .map(|index| {
            let bytes = match index {
                0 => 3_123,
                1..=70 => 210,
                _ => 209,
            };
            let mut text = format!("synthetic context {index:03} ");
            if index == 55 {
                text.push_str("synthetic-codex-many-part-marker ");
            }
            text.push_str(&".".repeat(bytes - text.len()));
            text
        })
        .collect()
}

fn rollout(session: &str, parts: &[String]) -> String {
    let content = parts
        .iter()
        .map(|text| serde_json::json!({"type": "input_text", "text": text}))
        .collect::<Vec<_>>();
    [
        serde_json::json!({"type": "session_meta", "payload": {
            "id": session, "session_id": session, "history_mode": "paginated"}}),
        serde_json::json!({"type": "response_item", "payload": {
            "type": "message", "role": "user", "content": content}}),
        serde_json::json!({"type": "response_item", "payload": {
            "type": "message", "role": "assistant",
            "content": [{"type": "output_text", "text": "Done."}]}}),
    ]
    .into_iter()
    .enumerate()
    .map(|(ordinal, mut record)| {
        record["ordinal"] = serde_json::json!(ordinal);
        record["timestamp"] = serde_json::json!("2026-12-13T10:00:00.000Z");
        format!("{record}\n")
    })
    .collect()
}

#[test]
fn a_prompt_in_many_small_parts_is_detected_and_exported_like_one_part() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("stores");
    let day = root.join("codex/sessions/2026/12/13");
    fs::create_dir_all(&day).unwrap();
    let parts = prompt_parts();
    assert_eq!(parts.iter().map(String::len).sum::<usize>(), 26_183);
    assert_eq!(parts.iter().map(String::len).max(), Some(3_123));
    let one = day.join(format!("rollout-one-{ONE_PART}.jsonl"));
    let many = day.join(format!("rollout-many-{MANY_PARTS}.jsonl"));
    fs::write(&one, rollout(ONE_PART, &[parts.join("\n")])).unwrap();
    fs::write(&many, rollout(MANY_PARTS, &parts)).unwrap();
    let rules = temp.path().join("rules.yaml");
    fs::write(&rules, RULES).unwrap();
    let log = temp.path().join("events.jsonl");

    let result = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .env_clear()
        .env("HOME", temp.path())
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env("XDG_STATE_HOME", temp.path().join("state-home"))
        .current_dir(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--client",
            "codex",
            "--no-local-config",
            "--install-inventory-disabled",
            "--no-default-rules",
            "--root",
        ])
        .arg(&root)
        .arg("--rules")
        .arg(&rules)
        .arg("--log-path")
        .arg(&log)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut detected = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            assert!(event_schema_validator().is_valid(event), "{event}");
            event["event_type"] == "detection"
                && event["rule_ids"] == serde_json::json!(["synthetic.codex.user_prompt"])
        })
        .map(|event| event["session_id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    detected.sort();
    assert_eq!(detected, [ONE_PART, MANY_PARTS]);
    let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
    let processing = &summary["source_processing"];
    assert_eq!(processing["quarantined_units"], serde_json::json!([]));
    assert_eq!(processing["selected_source_coverage"], "complete");

    // The transcript holds the prompt at the same place, with the same text
    // and record key, however Codex split it.
    let user_record = |source: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .env("HOME", temp.path())
            .args(["investigate", "transcript", "--json", "--source"])
            .arg(source)
            .args(["--client", "codex", "--source-id", "codex.sessions"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let page: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(page["quarantined_units"], 0);
        page["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["kind"] == "user_message")
            .cloned()
            .expect("the prompt is a transcript record")
    };
    let (one, many) = (user_record(&one), user_record(&many));
    for field in ["ordinal", "occurred_at", "text", "truncated", "record_key"] {
        assert_eq!(one[field], many[field], "{field}");
    }
    assert!(
        many["text"]
            .as_str()
            .unwrap()
            .starts_with("synthetic context 000 ")
    );
}
