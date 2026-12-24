//! A record with a value its harness never writes costs no other record its
//! detection, and a strict scan still fails on it.
use super::busy_sessions::upload;
use super::*;

/// A Claude record with one call, in which `fields` replace those of a usual
/// one, or remove them where they are null.
fn claude(session: Value, fields: Value) -> Value {
    let mut call = serde_json::json!({"type": "tool_use", "id": "toolu-1", "name": "Bash",
        "input": {"command": upload(1)}});
    let members = call.as_object_mut().unwrap();
    for (key, value) in fields.as_object().unwrap() {
        if value.is_null() {
            members.remove(key);
        } else {
            members.insert(key.clone(), value.clone());
        }
    }
    serde_json::json!({"type": "assistant", "uuid": "row", "sessionId": session,
        "timestamp": "2026-09-17T00:00:00Z",
        "message": {"role": "assistant", "content": [call]}})
}

fn pi(id: &str, call: Value) -> Value {
    serde_json::json!({"type": "message", "id": id, "timestamp": "2026-09-17T00:00:00.000Z",
        "message": {"role": "assistant", "content": [{"type": "toolCall", "id": call,
            "name": "bash", "arguments": {"command": upload(1)}}]}})
}

struct Scan {
    status: i32,
    failures: Vec<String>,
    /// The codes of the quarantined units.
    codes: Vec<String>,
    /// The sessions with a detection.
    sessions: Vec<String>,
}

fn scan(client: &str, path: &str, rows: &[Value], strict: bool) -> Scan {
    let temp = tempdir().unwrap();
    let root = temp.path().join("home");
    let file = root.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let text = rows.iter().map(|row| format!("{row}\n"));
    fs::write(&file, text.collect::<String>()).unwrap();
    let log = root.join("events.jsonl");
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env("HOME", &root)
        .args(["scan", "--no-local-config", "--once", "--client", client])
        .args(["--install-inventory-disabled", "--allow-fixtures", "--root"])
        .arg(&root)
        .arg("--log-path")
        .arg(&log)
        .arg("--state-path")
        .arg(root.join("state.json"));
    if strict {
        command.arg("--fail-on-source-errors");
    }
    let output = command.output().unwrap();
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    let code = |value: &Value| value["code"].as_str().unwrap().to_owned();
    let warnings = summary["diagnostic_warnings"].as_array().unwrap();
    let units = &summary["source_processing"]["quarantined_units"];
    let mut sessions = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["event_type"] == "detection")
        .map(|event| event["session_id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    sessions.sort();
    sessions.dedup();
    Scan {
        status: output.status.code().unwrap(),
        failures: warnings
            .iter()
            .filter(|warning| warning["classification"] == "observed_failure")
            .map(code)
            .collect(),
        codes: units.as_array().unwrap().iter().map(code).collect(),
        sessions,
    }
}

#[test]
fn a_damaged_record_fails_a_strict_scan_and_hides_no_detection() {
    let good = |session: &str| claude(session.into(), serde_json::json!({}));
    let bad = |fields: Value| claude("bad".into(), fields);
    for (code, damaged) in [
        ("unusable_call_id", bad(serde_json::json!({"id": "a/b"}))),
        (
            "unusable_tool_name",
            bad(serde_json::json!({"name": "a\nb"})),
        ),
        (
            "invalid_tool_request",
            bad(serde_json::json!({"name": null, "input": null})),
        ),
        (
            "missing_session_id",
            claude(Value::Null, serde_json::json!({})),
        ),
        (
            "unusable_session_id",
            claude("a\u{1}b".into(), serde_json::json!({})),
        ),
    ] {
        let rows = [good("before"), damaged, good("later")];
        for strict in [false, true] {
            let path = ".claude/projects/synthetic/session.jsonl";
            let scan = scan("claude", path, &rows, strict);
            assert_eq!(scan.status, if strict { 3 } else { 0 }, "{code}");
            assert_eq!(scan.failures, ["damaged_records_observed"], "{code}");
            assert_eq!(scan.codes, [code]);
            let sessions = scan.sessions;
            for session in ["before", "later"] {
                assert!(sessions.iter().any(|id| id == session), "{code} {session}");
            }
            // The call is still read, and reported where it has a session.
            let reported = matches!(code, "unusable_call_id" | "unusable_tool_name");
            assert_eq!(sessions.iter().any(|id| id == "bad"), reported, "{code}");
            // An event names the substitute of an ID by its own hash.
            let marked = sessions.iter().any(|id| id.starts_with("[session:"));
            assert_eq!(marked, code == "unusable_session_id", "{code}");
        }
    }
}

#[test]
fn a_strict_scan_passes_when_every_record_is_whole() {
    let header = serde_json::json!({"type": "session", "id": "synthetic", "version": 3,
        "timestamp": "2026-09-17T00:00:00.000Z", "cwd": "/synthetic"});
    let path = ".pi/agent/sessions/synthetic/session.jsonl";
    let whole = [header.clone(), pi("e1", "call-1".into())];
    let clean = scan("pi", path, &whole, true);
    assert_eq!((clean.status, clean.sessions.len()), (0, 1));
    assert!(clean.failures.is_empty() && clean.codes.is_empty());

    let damaged = [header, pi("e1", 5.into()), pi("e2", "call-2".into())];
    let scan = scan("pi", path, &damaged, true);
    assert_eq!((scan.status, scan.sessions.len()), (3, 1));
    assert_eq!(scan.failures, ["damaged_records_observed"]);
    assert_eq!(scan.codes, ["unusable_call_id"]);
}
