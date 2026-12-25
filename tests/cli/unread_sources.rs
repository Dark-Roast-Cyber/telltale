//! A source that cannot be read at all is reported again when it was read in
//! between, and as what it holds unread grows. A part without its message is
//! damage, and counts.
use super::damaged_records::scan_text;
use super::many_sessions::Home;
use super::*;
use rusqlite::Connection;
use serde_json::json;

const TIME: &str = "2026-09-17T00:00:00.000Z";
const CODEX: &str = ".codex/sessions/2026/09/17/rollout-synthetic.jsonl";

fn row(kind: &str, payload: Value) -> Value {
    json!({"type": kind, "timestamp": TIME, "payload": payload})
}

/// A rollout whose header is good or cannot be read, with that many more lines.
fn rollout(readable: bool, lines: usize) -> String {
    let header = if readable { "session_meta" } else { "" };
    let content = json!([{"type": "input_text", "text": "words"}]);
    let message = json!({"type": "message", "role": "user", "content": content});
    let rows = std::iter::once(row(header, json!({"id": "ses-a"})))
        .chain((0..lines).map(|_| row("response_item", message.clone())));
    rows.map(|row| format!("{row}\n")).collect()
}

/// What each `scanner_error` since `seen` lines of the log says, by field.
fn told(log: &Path, seen: &mut usize) -> Vec<Vec<String>> {
    let text = fs::read_to_string(log).unwrap();
    let events = text.lines().skip(*seen).map(|line| {
        let event: Value = serde_json::from_str(line).unwrap();
        event
    });
    let told = events
        .filter(|event| event["event_type"] == "scanner_error")
        .map(|event| {
            let evidence = event["evidence"].as_array().unwrap().iter();
            evidence
                .filter(|item| item["field"] != "source_path")
                .map(|item| item["redacted_value"].as_str().unwrap().to_owned())
                .collect()
        })
        .collect();
    *seen = text.lines().count();
    told
}

#[test]
fn an_unread_file_is_news_after_it_was_read_and_as_it_grows() {
    let temp = tempdir().unwrap();
    let log = temp.path().join("home/events.jsonl");
    let mut seen = 0;
    // Whether the header can be read, the lines after it, and what is told.
    for (step, (readable, lines, unread)) in [
        (false, 2, Some("3")),
        (false, 2, None),
        (false, 3, Some("4")),
        (false, 6, None),
        (false, 7, Some("8")),
        // It is read, and then not again.
        (true, 7, None),
        (false, 7, Some("8")),
        (false, 8, None),
    ]
    .into_iter()
    .enumerate()
    {
        let scan = scan_text(temp.path(), "codex", CODEX, &rollout(readable, lines), true);
        assert_eq!(scan.status, if readable { 0 } else { 3 }, "{step}");
        let expected = unread.map(|unread| vec!["canonical_acquisition_failed", unread]);
        assert_eq!(told(&log, &mut seen), Vec::from_iter(expected), "{step}");
    }
}

/// A store with the header of `session`, which is that of another store.
fn agent_store(home: &Home, session: &str) -> Connection {
    let store = Connection::open(home.file(".openclaw/agents/main/agent/openclaw-agent.sqlite"));
    let store = store.unwrap();
    store
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             PRIMARY KEY (session_id, seq)) STRICT;",
        )
        .unwrap();
    let header = json!({"type": "session", "version": 3, "id": session, "timestamp": TIME});
    add(&store, 0, &header);
    store
}

fn add(store: &Connection, seq: u32, event: &Value) {
    let row = rusqlite::params![seq, event.to_string()];
    let insert = "INSERT INTO transcript_events VALUES ('ses-a', ?1, ?2, 0, NULL)";
    store.execute(insert, row).unwrap();
}

/// The rows of a store are counted as well.
#[test]
fn an_unread_store_is_news_as_it_grows() {
    let home = Home::new();
    let store = agent_store(&home, "ses-b");
    let mut seen = 0;
    for rows in 1..=8_u32 {
        assert_eq!(home.fail("openclaw"), 3);
        let expected = rows.is_power_of_two().then(|| {
            let rows = rows.to_string();
            vec!["canonical_acquisition_failed".to_owned(), rows]
        });
        let told = told(&home.file("events.jsonl"), &mut seen);
        assert_eq!(told, Vec::from_iter(expected));
        let message = json!({"role": "user", "content": "words"});
        let event = json!({"type": "message", "id": "m", "timestamp": TIME, "message": message});
        add(&store, rows, &event);
    }
}

/// A store that another process has locked says nothing about what it holds: that
/// is told once, however often it was read in between, and hides no damage.
#[test]
fn a_locked_store_is_told_once() {
    let home = Home::new();
    let store = agent_store(&home, "ses-a");
    let mut seen = 0;
    let failed = "canonical_acquisition_failed";
    let mut step = |sql: &str, status: i32, expected: &[&[&str]]| {
        store.execute_batch(sql).unwrap();
        assert_eq!(home.fail("openclaw"), status, "{sql}");
        let told = told(&home.file("events.jsonl"), &mut seen);
        assert_eq!(told, expected, "{sql}");
    };
    step("BEGIN EXCLUSIVE", 3, &[&[failed]]);
    step("ROLLBACK", 0, &[]);
    step("BEGIN EXCLUSIVE", 3, &[]);
    let damage = "ROLLBACK; UPDATE transcript_events SET event_json = \
                  replace(event_json, 'ses-a', 'ses-b')";
    let repair = "ROLLBACK; UPDATE transcript_events SET event_json = \
                  replace(event_json, 'ses-b', 'ses-a')";
    step(damage, 3, &[&[failed, "1"]]);
    // It was not read in between.
    step("BEGIN EXCLUSIVE", 3, &[]);
    step("ROLLBACK", 3, &[]);
    step(&repair["ROLLBACK; ".len()..], 0, &[]);
    step(&damage["ROLLBACK; ".len()..], 3, &[&[failed, "1"]]);
}

/// Damage that no format has a code of its own for: a rollout that does not say how
/// its history is kept, and a store that is no database.
#[test]
fn malformed_sources_are_news_after_they_were_read() {
    let temp = tempdir().unwrap();
    let log = temp.path().join("home/events.jsonl");
    let mut seen = 0;
    let rollout = |mode: Value| {
        let mut header = row("session_meta", json!({"id": "ses-a", "history_mode": mode}));
        header["ordinal"] = json!(0);
        format!("{header}\n")
    };
    let failed = [["canonical_acquisition_failed", "1"]];
    for step in 0..3 {
        let scan = scan_text(temp.path(), "codex", CODEX, &rollout(json!(5)), true);
        assert_eq!(scan.status, 3);
        assert_eq!(told(&log, &mut seen), failed, "{step}");
        let good = rollout(json!("paginated"));
        let scan = scan_text(temp.path(), "codex", CODEX, &good, true);
        assert_eq!(scan.status, 0);
        assert!(told(&log, &mut seen).is_empty());
    }

    let home = Home::new();
    drop(agent_store(&home, "ses-a"));
    let path = home.file(".openclaw/agents/main/agent/openclaw-agent.sqlite");
    let good = fs::read(&path).unwrap();
    let mut seen = 0;
    for step in 0..3 {
        fs::write(&path, "no database".repeat(200)).unwrap();
        assert_eq!(home.fail("openclaw"), 3);
        let told_now = told(&home.file("events.jsonl"), &mut seen);
        assert_eq!(told_now, [["canonical_acquisition_failed"]], "{step}");
        fs::write(&path, &good).unwrap();
        assert_eq!(home.fail("openclaw"), 0);
        assert!(told(&home.file("events.jsonl"), &mut seen).is_empty());
    }
}

#[test]
fn a_part_without_its_message_is_damage_and_counts() {
    let home = Home::new();
    let store = Connection::open(home.file(".local/share/opencode/opencode.db")).unwrap();
    store
        .execute_batch(
            "CREATE TABLE session_v2 (id text PRIMARY KEY, agent text, model text);
             CREATE TABLE session_message (id text PRIMARY KEY, session_id text NOT NULL, \
             type text NOT NULL, seq integer NOT NULL, time_created integer NOT NULL, \
             time_updated integer NOT NULL, data text NOT NULL);
             CREATE UNIQUE INDEX i ON session_message (session_id, seq);
             CREATE TABLE session_part (message_id text NOT NULL, session_id text NOT NULL, \
             ordinal integer NOT NULL, type text NOT NULL, call_id text, time_created integer, \
             time_updated integer, data text NOT NULL, PRIMARY KEY (message_id, ordinal));
             INSERT INTO session_v2 VALUES ('ses-a', NULL, NULL);
             INSERT INTO session_message VALUES ('m1', 'ses-a', 'user', 1, 1775000000000, \
             1775000000000, '{\"text\":\"words\",\"time\":{\"created\":1775000000000}}');",
        )
        .unwrap();
    let mut seen = 0;
    assert_eq!(home.fail("opencode"), 0);
    assert!(told(&home.file("events.jsonl"), &mut seen).is_empty());
    for (ordinal, count) in [(0, Some("1")), (1, Some("2")), (-1, None), (-2, Some("4"))] {
        let insert = "INSERT INTO session_part VALUES ('gone', 'ses-a', ?1, 'text', NULL, \
                      1775000000000, 1775000000000, '{\"type\":\"text\",\"text\":\"words\"}')";
        store.execute(insert, [ordinal]).unwrap();
        assert_eq!(home.fail("opencode"), 3);
        let expected =
            count.map(|count| vec!["canonical_units_quarantined", "orphaned_native_part", count]);
        let told = told(&home.file("events.jsonl"), &mut seen);
        assert_eq!(told, Vec::from_iter(expected), "{ordinal}");
    }
}
