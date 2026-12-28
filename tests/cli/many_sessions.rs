//! Sources with more sessions than are evaluated: which ones are, and what is
//! reported of the others.
use super::busy_sessions::upload;
use super::*;
use rusqlite::Connection;

pub(super) struct Home {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
}

/// What one scan added to the log: the sessions with a detection and the notices
/// of units not evaluated. `left_out` counts those units.
#[derive(Debug, PartialEq)]
pub(super) struct Scan {
    pub(super) detections: Vec<String>,
    pub(super) notices: usize,
    pub(super) left_out: u64,
}

impl Home {
    pub(super) fn new() -> Self {
        let temp = tempdir().unwrap();
        let root = temp.path().join("home");
        fs::create_dir_all(&root).unwrap();
        Self { _temp: temp, root }
    }

    pub(super) fn file(&self, path: &str) -> std::path::PathBuf {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    }

    pub(super) fn scan(&self, client: &str) -> Scan {
        self.scan_with_summary(client).0
    }

    /// The exit status of a strict scan of sources that may fail.
    pub(super) fn fail(&self, client: &str) -> i32 {
        self.run(client).status.code().unwrap()
    }

    fn run(&self, client: &str) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env("HOME", &self.root)
            .args(["scan", "--no-local-config", "--once", "--client", client])
            .args(["--install-inventory-disabled", "--fail-on-source-errors"])
            // Has every source read although it is unchanged.
            .args(["--rebuild-baselines", "--root"])
            .arg(&self.root)
            .arg("--log-path")
            .arg(self.root.join("events.jsonl"))
            .arg("--state-path")
            .arg(self.root.join("state.json"))
            .output()
            .unwrap()
    }

    pub(super) fn scan_with_summary(&self, client: &str) -> (Scan, Value) {
        let log = self.root.join("events.jsonl");
        let seen = fs::read_to_string(&log).map_or(0, |text| text.lines().count());
        let output = self.run(client);
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        let processing = &summary["source_processing"];
        assert_eq!(processing["failures"], serde_json::json!([]));
        let left_out = processing["quarantined_unit_count"].as_u64().unwrap();
        let status = if left_out == 0 { 0 } else { 3 };
        assert_eq!(output.status.code(), Some(status), "{processing}");
        let text = fs::read_to_string(&log).unwrap();
        let events = text.lines().skip(seen);
        let events = events.map(|line| serde_json::from_str::<Value>(line).unwrap());
        let (mut detections, mut notices) = (Vec::new(), 0);
        for event in events {
            if event["event_type"] == "detection" {
                detections.push(event["session_id"].as_str().unwrap().to_owned());
            }
            let error = &event["evidence"][0]["redacted_value"];
            notices += usize::from(error == "canonical_units_quarantined");
        }
        detections.sort();
        let scan = Scan {
            detections,
            notices,
            left_out,
        };
        (scan, summary)
    }
}

/// An OpenClaw agent store. Its rows are read by session ID, so what is new can
/// come first.
struct Store {
    home: Home,
    connection: Connection,
    rows: i64,
}

impl Store {
    fn new() -> Self {
        let home = Home::new();
        let path = home.file(".openclaw/agents/main/agent/openclaw-agent.sqlite");
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
                 event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
                 PRIMARY KEY (session_id, seq)) STRICT;",
            )
            .unwrap();
        Self {
            home,
            connection,
            rows: 0,
        }
    }

    /// Adds a call or message to each session, one second after the last row.
    fn add(&mut self, rows: impl IntoIterator<Item = (String, Option<String>)>) {
        let all = self.connection.transaction().unwrap();
        for (session, command) in rows {
            self.rows += 1;
            let created = 1_789_000_000_000 + self.rows * 1000;
            let time = "2026-09-17T00:00:00.000Z";
            let content = match command {
                None => serde_json::json!({"role": "user", "content": "hello"}),
                Some(command) => serde_json::json!({"role": "assistant", "content": [
                    {"type": "toolCall", "id": format!("call-{}", self.rows), "name": "exec",
                        "arguments": {"command": command}}],
                    "provider": "synthetic", "model": "synthetic-model"}),
            };
            let header = serde_json::json!({"type": "session", "version": 3, "id": session,
                "timestamp": time, "cwd": "/synthetic"});
            let entry = serde_json::json!({"type": "message", "id": format!("row-{}", self.rows),
                "parentId": null, "timestamp": time, "message": content});
            for (seq, entry) in [(0, header), (self.rows, entry)] {
                all.execute(
                    "INSERT OR IGNORE INTO transcript_events (session_id, seq, event_json, \
                     created_at) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![session, seq, entry.to_string(), created],
                )
                .unwrap();
            }
        }
        all.commit().unwrap();
    }

    fn add_quiet(&mut self, prefix: &str, sessions: usize) {
        self.add((0..sessions).map(|at| (format!("{prefix}{at:04}"), None)));
    }

    fn scan(&self) -> Scan {
        self.home.scan("openclaw")
    }
}

#[test]
fn a_store_evaluates_the_sessions_with_the_latest_rows() {
    let mut store = Store::new();
    store.add_quiet("zzz", 4_095);
    store.add([("zzzz".to_owned(), Some(upload(1)))]);
    let first = store.scan();
    assert_eq!(first.detections, ["zzzz"]);
    assert_eq!((first.notices, first.left_out), (0, 0));

    // The lowest ID is the newest session.
    store.add([("aaa".to_owned(), Some(upload(2)))]);
    let grown = store.scan();
    assert_eq!(grown.detections, ["aaa"]);
    assert_eq!((grown.notices, grown.left_out), (1, 1));

    // Neither is reported again, though `zzzz` is read after ten more now.
    store.add_quiet("aab", 10);
    let grown = store.scan();
    assert_eq!(grown.detections, [""; 0]);
    assert_eq!(grown.left_out, 11);
    let unchanged = store.scan();
    assert_eq!(unchanged.detections, [""; 0]);
    assert_eq!((unchanged.notices, unchanged.left_out), (0, 11));
}

fn append(path: &Path, rows: impl IntoIterator<Item = (String, Option<String>)>) {
    let mut text = fs::read_to_string(path).unwrap_or_default();
    let first = text.lines().count();
    for (row, (session, command)) in (first..).zip(rows) {
        let (kind, content) = match command {
            None => ("user", serde_json::json!("hello")),
            Some(command) => (
                "assistant",
                serde_json::json!([{"type": "tool_use", "id": format!("toolu-{row}"),
                    "name": "Bash", "input": {"command": command}}]),
            ),
        };
        let row = serde_json::json!({"type": kind, "uuid": format!("row-{row}"),
            "sessionId": session, "timestamp": "2026-09-17T00:00:00Z",
            "message": {"role": kind, "content": content}});
        text.push_str(&format!("{row}\n"));
    }
    fs::write(path, text).unwrap();
}

/// Sessions written since the last scan and left out of this one were never
/// evaluated, so each scan that finds some says so.
#[test]
fn what_no_scan_evaluated_is_reported_each_time() {
    let home = Home::new();
    let file = home.file(".claude/projects/synthetic/session.jsonl");
    let quiet = |prefix: &'static str, sessions: usize| {
        (0..sessions).map(move |at| (format!("{prefix}{at}"), None))
    };
    append(&file, quiet("a", 4_096 + 8_192));
    let scan = home.scan("claude");
    assert_eq!((scan.notices, scan.left_out), (1, 8_192));
    assert_eq!(home.scan("claude").notices, 0);

    // Fewer than twice as many are left out as at the last notice, but one of
    // them is an attack that no scan has seen.
    append(&file, [("attack".to_owned(), Some(upload(1)))]);
    append(&file, quiet("b", 4_096));
    let scan = home.scan("claude");
    assert_eq!(scan.detections, [""; 0]);
    assert_eq!((scan.notices, scan.left_out), (1, 8_192 + 4_097));
    assert_eq!(home.scan("claude").notices, 0);

    // Those left out for these had been evaluated.
    append(&file, quiet("c", 10));
    let scan = home.scan("claude");
    assert_eq!((scan.notices, scan.left_out), (0, 8_192 + 4_107));

    // Another file in its place is all new.
    fs::remove_file(&file).unwrap();
    append(&file, quiet("d", 4_096 + 8_193));
    assert_eq!(home.scan("claude").notices, 1);
    assert_eq!(home.scan("claude").notices, 0);
}

/// A call that states no session is evaluated beside more sessions than a scan
/// takes, and what is left out for them is still told.
#[test]
fn a_call_without_a_session_hides_no_session_that_was_left_out() {
    let home = Home::new();
    let file = home.file(".claude/projects/synthetic/session.jsonl");
    append(&file, (0..4_100).map(|at| (format!("a{at}"), None)));
    append(&file, [(String::new(), Some(upload(1)))]);
    let scan = home.scan("claude");
    assert_eq!(scan.detections.len(), 1);
    assert!(scan.detections[0].starts_with("[session:"));
    // Five sessions, and the call by itself for the session it lacks.
    assert_eq!((scan.notices, scan.left_out), (1, 5 + 1));
}

/// Activity counts hold a limited number of different tools, hosts and kinds of
/// path. What they leave out costs no session its detection, whether all of the
/// sessions are evaluated or some are left out.
#[test]
fn more_tools_hosts_and_paths_than_are_counted_cost_no_detection() {
    for sessions in [4_094, 4_200] {
        let home = Home::new();
        let file = home.file(".claude/projects/synthetic/session.jsonl");
        let early = sessions - 4_094;
        let mut text = String::new();
        for at in 0..sessions {
            let path = ["/etc/hosts", "/tmp/a", "src/a.rs", "/home/u/.ssh/config"][at % 4];
            let row = serde_json::json!({"type": "assistant", "uuid": format!("many-{at}"),
                "sessionId": format!("many-{at}"), "timestamp": "2026-09-17T00:00:00Z",
                "message": {"role": "assistant", "content": [{"type": "tool_use",
                    "id": format!("many-{at}"), "name": format!("mcp__synthetic__tool{at}"),
                    "input": {"url": format!("https://host{at}.example.invalid/a"),
                        "path": path}}]}});
            text.push_str(&format!("{row}\n"));
            if at == early {
                fs::write(&file, &text).unwrap();
                append(&file, [("before".to_owned(), Some(upload(1)))]);
                text = fs::read_to_string(&file).unwrap();
            }
        }
        fs::write(&file, &text).unwrap();
        append(&file, [("after".to_owned(), Some(upload(2)))]);
        let (scan, summary) = home.scan_with_summary("claude");
        for session in ["before", "after"] {
            assert!(
                scan.detections.iter().any(|id| id == session),
                "{sessions} {session}"
            );
        }
        assert_eq!(scan.left_out, u64::try_from(early).unwrap());
        let processing = &summary["source_processing"];
        assert!(
            processing["skipped_activity_facts"].as_u64() > Some(0),
            "{processing}"
        );
        assert_eq!(processing["selected_source_coverage"], "partial");
    }
}

/// Rows without a session are evaluated one by one, so each counts as a session.
#[test]
fn rows_without_a_session_count_as_one_each() {
    let home = Home::new();
    let file = home.file(".pi/agent/sessions/synthetic/session.jsonl");
    let write = |rows: usize| {
        let row = |at: usize| {
            serde_json::json!({"type": "message", "id": format!("row-{at}"), "parentId": null,
                "timestamp": "2026-09-17T00:00:00.000Z",
                "message": {"role": "user", "content": "hello"}})
        };
        let text = (0..rows).map(|at| format!("{}\n", row(at)));
        fs::write(&file, text.collect::<String>()).unwrap();
    };
    write(4_096);
    let scan = home.scan("pi");
    assert_eq!((scan.notices, scan.left_out), (0, 0));
    write(5_000);
    let scan = home.scan("pi");
    assert_eq!((scan.notices, scan.left_out), (1, 904));
    assert_eq!(home.scan("pi").notices, 0);
}

/// Rows are read by session, so one that an earlier session gets moves every later
/// row. A value left out of a later session is still the one already reported.
#[test]
fn a_row_of_an_earlier_session_makes_no_reported_value_news() {
    let mut store = Store::new();
    let quiet = || ("a".to_owned(), None);
    let long = Some("x".repeat(100_000));
    store.add([quiet(), ("z".to_owned(), long)]);
    for _ in 0..8 {
        store.scan();
        store.add([quiet()]);
    }
    let log = fs::read_to_string(store.home.root.join("events.jsonl")).unwrap();
    let events = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let reported = events.filter(|event| {
        event["event_type"] == "scanner_error"
            && event["evidence"][0]["redacted_value"] == "canonical_values_bounded"
    });
    assert_eq!(reported.count(), 1);
}
