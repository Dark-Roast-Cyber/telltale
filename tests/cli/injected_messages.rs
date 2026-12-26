//! User-role text a harness wrote: a transcript labels it and a scan reads it
//! as before, so text that reaches the model that way is still detected.
//! Records are synthetic.

use super::*;

const RULES: &str = r#"title: Synthetic user text marker
id: 0d4c3b2a-1f5e-4a6b-8c7d-9e0f1a2b3c4d
name: synthetic.injected.user_text
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection:
        - message.user_text|re: 'synthetic-injected-marker'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 3
    explanation: 'Synthetic test.'
    tags: [synthetic]
"#;

fn telltale(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state-home"))
        .current_dir(home);
    command
}

/// What a scan detects in a session of one user record, and that record as
/// the transcript command prints it.
fn read(marked: bool) -> (Vec<Value>, Value) {
    let temp = tempdir().unwrap();
    let store = temp.path().join("stores/claude/projects/p/session.jsonl");
    fs::create_dir_all(store.parent().unwrap()).unwrap();
    let mut line = serde_json::json!({"type": "user", "sessionId": "injected", "uuid": "u1",
        "timestamp": "2026-11-20T10:00:01Z",
        "message": {"role": "user", "content": "Skill text: synthetic-injected-marker"}});
    if marked {
        line["isMeta"] = serde_json::json!(true);
    }
    fs::write(&store, format!("{line}\n")).unwrap();
    let rules = temp.path().join("rules.yaml");
    fs::write(&rules, RULES).unwrap();
    let log = temp.path().join("events.jsonl");
    let result = telltale(temp.path())
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--client",
            "claude",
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
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            assert!(event_schema_validator().is_valid(event), "{event}");
            event["event_type"] == "detection"
        })
        .map(|event| {
            serde_json::json!([
                event["rule_ids"],
                event["evidence"],
                event["risk_score"],
                event["severity"]
            ])
        })
        .collect();
    let output = telltale(temp.path())
        .args(["investigate", "transcript", "--json", "--source"])
        .arg(&store)
        .args(["--client", "claude", "--source-id", "claude.projects"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let page: Value = serde_json::from_slice(&output.stdout).unwrap();
    (detections, page["records"][0].clone())
}

#[test]
fn a_marked_message_is_labelled_and_detected_like_any_other() {
    let (plain_detections, plain) = read(false);
    let (detections, mut record) = read(true);
    assert_eq!(plain_detections.len(), 1, "{plain_detections:?}");
    assert_eq!(detections, plain_detections);
    // The label is one more member; an unlabelled record is printed as before.
    assert_eq!(plain.get("injected"), None);
    let label = record.as_object_mut().unwrap().remove("injected");
    assert_eq!(label, Some(serde_json::json!("marked")));
    assert_eq!(record, plain);
}
