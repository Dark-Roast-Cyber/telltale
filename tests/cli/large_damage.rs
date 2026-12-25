//! A session file over 128 MiB is scanned and reported as a smaller one is, with
//! whatever is damaged in it.
use super::busy_sessions::upload;
use super::many_sessions::Home;
use super::*;
use serde_json::json;
use std::io::Write;

const TIME: &str = "2026-09-17T00:00:00.000Z";
/// Records of 1 MiB that make a file large.
const PADDING: u64 = 129;

/// Appends the lines, each of 1 MiB if it is `padded`.
fn append(path: &Path, lines: impl IntoIterator<Item = Value>, padded: bool) {
    let mut file = fs::File::options()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for line in lines {
        let mut line = line.to_string().into_bytes();
        if padded {
            line.resize((1 << 20) - 1, b' ');
        }
        line.push(b'\n');
        file.write_all(&line).unwrap();
    }
}

fn append_text(path: &Path, text: &str) {
    let mut file = fs::File::options().append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn claude(session: Value, id: &str, call: Value, command: &str) -> Value {
    json!({"type": "assistant", "sessionId": session, "uuid": id, "timestamp": TIME,
        "message": {"role": "assistant", "content": [{"type": "tool_use", "id": call,
            "name": "Bash", "input": {"command": command}}]}})
}

/// A call that no rule finds anything in.
fn harmless(session: &str, id: &str, call: Value) -> Value {
    let mut record = claude(session.into(), id, call, "");
    record["message"]["content"][0]["name"] = json!("Read");
    record["message"]["content"][0]["input"] = json!({"file_path": "/synthetic/notes.txt"});
    record
}

fn snapshots() -> impl Iterator<Item = Value> {
    (0..PADDING).map(|_| json!({"type": "file-history-snapshot"}))
}

/// The codes of the units a scan lists, the warnings, and what the last event of
/// the source's damage says.
fn told(home: &Home, summary: &Value) -> (Vec<String>, Vec<String>, Vec<String>) {
    let codes = |list: &Value| {
        let list = list.as_array().unwrap().iter();
        list.map(|item| item["code"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let events = fs::read_to_string(home.file("events.jsonl")).unwrap();
    let mut events = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let event = events
        .rfind(|event| event["evidence"][0]["redacted_value"] == "canonical_units_quarantined");
    let evidence = event.iter().flat_map(|event| {
        let evidence = event["evidence"].as_array().unwrap().iter();
        evidence.filter(|item| item["field"] != "source_path")
    });
    let evidence = evidence.map(|item| format!("{}={}", item["field"], item["redacted_value"]));
    (
        codes(&summary["source_processing"]["quarantined_units"]),
        codes(&summary["diagnostic_warnings"]),
        evidence.collect(),
    )
}

/// Lines are missing, records before the last are damaged, and the harness is still
/// writing one more. The attack in the last whole record is found.
#[test]
fn an_attack_after_a_gap_and_damage_is_found_in_a_file_of_any_size() {
    let row = |ordinal: u64, kind: &str, payload: Value| json!({"ordinal": ordinal, "type": kind, "timestamp": TIME, "payload": payload});
    let call = |ordinal: u64, id: Value, command: &str| {
        row(
            ordinal,
            "response_item",
            json!({"type": "function_call", "name": "exec_command", "call_id": id,
                "arguments": json!({"cmd": command}).to_string()}),
        )
    };
    let mut reports = Vec::new();
    for padding in [0, PADDING] {
        let home = Home::new();
        let path = home.file(".codex/sessions/2026/09/17/rollout-synthetic.jsonl");
        let meta = json!({"id": "ses-a", "history_mode": "paginated"});
        append(&path, [row(0, "session_meta", meta)], false);
        let usage = json!({"type": "token_count"});
        let usage = (1..=padding).map(|ordinal| row(ordinal, "event_msg", usage.clone()));
        append(&path, usage, true);
        let next = padding + 1;
        let mut two = call(next + 6, json!("two"), "true");
        two["session_id"] = json!("ses-a");
        two["payload"]["session_id"] = json!("ses-b");
        append(
            &path,
            [
                call(next, json!("c-1"), "true"),
                // Three records are gone.
                call(next + 4, json!(5), "true"),
                // Longer than is read of a line.
                call(next + 5, json!("long"), &"x".repeat(9 << 20)),
                two,
                call(next + 7, json!("c-2"), &upload(1)),
            ],
            false,
        );
        append_text(&path, "{\"ordinal\":");
        let (scan, summary) = home.scan_with_summary("codex");
        assert_eq!(scan.detections, ["ses-a"], "{padding}");
        assert_eq!((scan.notices, scan.left_out), (1, 4), "{padding}");
        let told = told(&home, &summary);
        assert_eq!(
            told.0,
            [
                "missing_records",
                "unusable_call_id",
                "unreadable_record",
                "conflicting_session_ids"
            ]
        );
        assert!(told.1.contains(&"damaged_records_observed".to_owned()));
        reports.push(told);
        // What was reported is not repeated.
        let (scan, _) = home.scan_with_summary("codex");
        assert_eq!((scan.detections.len(), scan.notices), (0, 0), "{padding}");
    }
    assert_eq!(reports[0], reports[1]);
}

/// The last line is not whole yet. That is no failure at any size and however old the
/// file is, and a later scan reads the line.
#[test]
fn an_unfinished_last_line_is_no_failure_in_a_file_of_any_size() {
    for large in [false, true] {
        let home = Home::new();
        let path = home.file(".claude/projects/synthetic/session.jsonl");
        append(&path, [harmless("a", "1", json!("c-1"))], false);
        if large {
            append(&path, snapshots(), true);
        }
        let last = claude("a".into(), "2", json!("c-2"), &upload(1)).to_string();
        let (written, rest) = last.split_at(last.len() - 9);
        append_text(&path, written);
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3_600);
        let file = fs::File::options().append(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        // It asserts an exit status of 0 where nothing is left out.
        let scan = home.scan("claude");
        assert_eq!((scan.notices, scan.left_out), (0, 0), "{large}");
        assert!(scan.detections.is_empty(), "{large}");
        append_text(&path, rest);
        let scan = home.scan("claude");
        assert_eq!(scan.detections, ["a"], "{large}");
        assert_eq!((scan.notices, scan.left_out), (0, 0), "{large}");
    }
}

/// A file grows past 128 MiB. Nothing that was reported of it is repeated, and
/// another kind of damage, a further session with some and a further finding are
/// news as in a smaller one.
#[test]
fn a_file_that_grows_large_repeats_nothing_and_hides_nothing() {
    let home = Home::new();
    let path = home.file(".claude/projects/synthetic/session.jsonl");
    let damaged = |session: &str, id: &str| harmless(session, id, json!(5));
    append(
        &path,
        [
            damaged("a", "1"),
            damaged("a", "2"),
            damaged("a", "3"),
            damaged("a", "4"),
            claude("a".into(), "5", json!("c-5"), &upload(1)),
        ],
        false,
    );
    let scan = home.scan("claude");
    assert_eq!(scan.detections, ["a"]);
    assert_eq!((scan.notices, scan.left_out), (1, 4));
    append(&path, snapshots(), true);
    let mut unnamed = harmless("a", "9", json!("c-9"));
    unnamed["message"]["content"][0]["name"] = json!(5);
    // Only the eighth would be news by its number.
    for (record, detections, notices, left_out) in [
        // Nothing but the size changed.
        (None, vec![], 0, 4),
        // The fifth record of a kind that was reported, and another kind.
        (Some(damaged("a", "6")), vec![], 0, 5),
        (Some(unnamed), vec![], 1, 6),
        // A session that had none so far.
        (Some(damaged("b", "7")), vec![], 1, 7),
        (
            Some(claude("c".into(), "8", json!("c-8"), &upload(1))),
            vec!["c"],
            0,
            7,
        ),
    ] {
        let what = format!("{record:?}");
        append(&path, record, false);
        let scan = home.scan("claude");
        assert_eq!(scan.detections, detections, "{what}");
        assert_eq!((scan.notices, scan.left_out), (notices, left_out), "{what}");
    }
}
