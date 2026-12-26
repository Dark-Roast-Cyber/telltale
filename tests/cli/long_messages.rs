//! A user message over 64 KiB, such as a pasted log, is read by the rules to
//! its end. Records are synthetic.

use super::*;

const RULES: &str = r#"title: Synthetic long message marker
id: 7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f
name: synthetic.long_message.user_text
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection:
        - message.user_text|re: 'synthetic-long-message-marker'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 3
    explanation: 'Synthetic test.'
    tags: [synthetic]
"#;

/// Each client's store path and the lines of a session whose prompt is `text`.
fn sessions(text: &str) -> Vec<(&'static str, &'static str, Vec<Value>)> {
    let time = "2026-11-20T10:00:01Z";
    vec![
        (
            "claude",
            "claude/projects/p/session.jsonl",
            vec![
                serde_json::json!({"type": "user", "sessionId": "long", "uuid": "u1",
                    "timestamp": time, "message": {"role": "user", "content": text}}),
            ],
        ),
        (
            "codex",
            "codex/sessions/2026/11/20/rollout-long.jsonl",
            vec![
                serde_json::json!({"type": "session_meta", "timestamp": time,
                    "payload": {"id": "long", "session_id": "long"}}),
                serde_json::json!({"type": "response_item", "timestamp": time,
                    "payload": {"type": "message", "role": "user",
                        "content": [{"type": "input_text", "text": text}]}}),
            ],
        ),
        (
            "copilot",
            "copilot/session-state/long/events.jsonl",
            vec![
                serde_json::json!({"id": "start", "type": "session.start",
                    "data": {"sessionId": "long", "version": 1}}),
                serde_json::json!({"id": "prompt", "type": "user.message", "timestamp": time,
                    "data": {"content": text}}),
            ],
        ),
        (
            "qwen",
            "qwen/projects/long/chats/session.jsonl",
            vec![
                serde_json::json!({"uuid": "u1", "parentUuid": null, "sessionId": "long",
                    "timestamp": time, "type": "user",
                    "message": {"role": "user", "parts": [{"text": text}]}}),
            ],
        ),
    ]
}

/// Detections of a scan, and the scan's source accounting.
fn scan(client: &str, relative: &str, lines: &[Value]) -> (usize, Value) {
    let temp = tempdir().unwrap();
    let store = temp.path().join("stores").join(relative);
    fs::create_dir_all(store.parent().unwrap()).unwrap();
    let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(&store, body).unwrap();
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
            client,
            "--no-local-config",
            "--install-inventory-disabled",
            "--no-default-rules",
            "--root",
        ])
        .arg(temp.path().join("stores"))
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
    let detections = fs::read_to_string(&log)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            assert!(event_schema_validator().is_valid(event), "{event}");
            event["rule_ids"] == serde_json::json!(["synthetic.long_message.user_text"])
        })
        .count();
    let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
    (detections, summary["source_processing"].clone())
}

#[test]
fn a_match_at_the_end_of_a_long_message_is_detected() {
    let text = format!(
        "{}synthetic-long-message-marker",
        "Synthetic log line, all well.\n".repeat(7_000)
    );
    assert!(text.len() > 200_000);
    for (client, relative, lines) in sessions(&text) {
        let (detections, processing) = scan(client, relative, &lines);
        assert_eq!(detections, 1, "{client}: {processing}");
        assert_eq!(
            processing["selected_source_coverage"], "complete",
            "{client}: {processing}"
        );
    }
}
