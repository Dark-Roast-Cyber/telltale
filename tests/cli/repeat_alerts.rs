//! A session is reported again for a match that is new, changed or more severe,
//! and not because evidence it was reported with is no longer read.

use super::*;

const MINUTE: i64 = 60_000;
const COMMAND: &str = "printf synthetic-v2-command-marker";

struct Store {
    h: Harness,
    writer: Connection,
}

impl Store {
    fn new() -> Self {
        let h = Harness::new();
        let writer = Connection::open(&h.database).unwrap();
        writer.execute_batch(SESSION_SCHEMA).unwrap();
        session(&writer, "ses");
        Self { h, writer }
    }

    fn call(&self, seq: i64, minute: i64, command: &str, output: &str) {
        let state = serde_json::json!({"status": "completed",
            "content": [{"type": "text", "text": output}]});
        let data = assistant(bash(&format!("call_{seq}"), command, state));
        let time = T0 + minute * MINUTE;
        message(&self.writer, &format!("msg_{seq}"), "ses", seq, time, data);
    }

    /// The commands of each detection that one more scan writes.
    fn scan(&self) -> Vec<Vec<String>> {
        new_detections(&self.h, "opencode", &[])
    }
}

fn new_detections(h: &Harness, client: &str, extra: &[&str]) -> Vec<Vec<String>> {
    let seen = fs::read_to_string(&h.log).map_or(0, |log| log.lines().count());
    let output = h.scan_client(client, extra);
    assert!(output.status.success(), "{output:?}");
    let events = h.events();
    let detections = events[seen..]
        .iter()
        .filter(|event| event["event_type"] == "detection");
    detections
        .map(|event| {
            assert!(event_schema_validator().is_valid(event), "{event}");
            let evidence = event["evidence"].as_array().unwrap().iter();
            let commands = evidence.filter(|item| item["field"] == "command");
            commands
                .map(|item| item["redacted_value"].as_str().unwrap().to_owned())
                .collect()
        })
        .collect()
}

#[test]
fn calls_that_leave_the_reread_window_do_not_repeat_a_session() {
    let store = Store::new();
    let commands = ["a", "b", "c"].map(|name| format!("{COMMAND} {name}"));
    for (seq, minute) in [(0, 0), (1, 12), (2, 24)] {
        store.call(seq, minute, &commands[seq as usize], "ok");
        let found = store.scan();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains(&commands[seq as usize]));
    }
    for _ in 0..3 {
        assert!(store.scan().is_empty());
    }
}

#[test]
fn an_identical_command_is_reported_whenever_it_runs_again() {
    let store = Store::new();
    // Inside the window that is read again, just past it, and long after.
    for (seq, minute) in [(0, 0), (1, 4), (2, 15), (3, 600)] {
        store.call(seq, minute, COMMAND, "ok");
        assert_eq!(store.scan().len(), 1, "after {minute} minutes");
        assert!(store.scan().is_empty(), "after {minute} minutes");
    }
}

#[test]
fn a_call_that_changes_is_reported_once_and_a_lower_severity_is_not() {
    let store = Store::new();
    store.call(0, 0, COMMAND, "ok");
    assert_eq!(store.scan().len(), 1);
    let changed = format!("{COMMAND} changed");
    let state = serde_json::json!({"status": "completed",
        "content": [{"type": "text", "text": "ok"}]});
    let data = assistant(bash("call_0", &changed, state));
    update(&store.writer, "msg_0", T0 + MINUTE, data);
    let found = store.scan();
    assert_eq!(found.len(), 1);
    assert!(found[0].iter().all(|command| *command == changed));
    assert!(store.scan().is_empty());
    // A result of a rule with a lower score, then that result alone.
    store.call(1, 20, "true", "synthetic-v2-result-marker");
    assert_eq!(store.scan().len(), 1);
    assert!(store.scan().is_empty());
    // The first rule again, which takes the score back to what it was.
    store.call(2, 40, COMMAND, "ok");
    assert_eq!(store.scan().len(), 1);
}

/// A dry run decides like a scan and records nothing; a backfill reports all.
#[test]
fn a_dry_run_and_a_backfill_report_as_before() {
    let store = Store::new();
    store.call(0, 0, &format!("{COMMAND} a"), "ok");
    assert_eq!(store.scan().len(), 1);
    store.call(1, 12, &format!("{COMMAND} b"), "ok");
    assert_eq!(store.scan().len(), 1);
    let selected = |extra: &[&str]| {
        let output = store.h.scan_with(extra);
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        summary["detection_flow"]["emitted_detection_count"].clone()
    };
    let state = fs::read(&store.h.state).unwrap();
    // Only the second call is read now.
    assert_eq!(selected(&["--dry-run"]), 0);
    store.call(2, 13, &format!("{COMMAND} c"), "ok");
    assert_eq!(selected(&["--dry-run"]), 1);
    assert_eq!(selected(&["--dry-run"]), 1);
    assert_eq!(fs::read(&store.h.state).unwrap(), state);
    assert_eq!(selected(&["--backfill"]), 1);
    assert_eq!(selected(&["--backfill"]), 1);
    assert_eq!(store.scan().len(), 1);
    assert!(store.scan().is_empty());
}

/// A session file is read whole, but can be rewritten with less in it.
#[test]
fn a_rewritten_session_file_repeats_nothing_and_hides_no_new_call() {
    let h = Harness::new();
    let file = h.root.join(".claude/projects/synthetic/session.jsonl");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let write = |calls: &[usize], timed: bool| {
        let rows = calls.iter().map(|index| {
            let mut row = serde_json::json!({"type": "assistant", "uuid": format!("call-{index}"),
                "sessionId": "synthetic", "timestamp": format!("2026-09-17T00:{index:02}:00Z"),
                "message": {"role": "assistant", "content": [{"type": "tool_use",
                    "id": format!("toolu-{index}"), "name": "Bash",
                    "input": {"command": COMMAND}}]}});
            if !timed {
                row.as_object_mut().unwrap().remove("timestamp");
                row["sessionId"] = "untimed".into();
            }
            format!("{row}\n")
        });
        fs::write(&file, rows.collect::<String>()).unwrap();
        new_detections(&h, "claude", &[]).len()
    };
    assert_eq!(write(&[1, 2, 3], true), 1);
    assert_eq!(write(&[1, 2], true), 0);
    // These records are known by their position. The one that now has the first
    // says the same as the one that had it, at another time.
    assert_eq!(write(&[9], true), 1);
    assert_eq!(write(&[9], true), 0);
    // Without a time it could be either, so it is reported.
    assert_eq!(write(&[1, 2, 3], false), 1);
    assert_eq!(write(&[9], false), 1);
    assert_eq!(write(&[9], false), 0);
}
