//! `telltale investigate transcript` through the real binary. Stores are
//! synthetic; failures name a field, never record text.

use super::*;

const SECRET_TAIL: &str = "Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO";
const RESULT_MARKER: &str = "synthetic-result-body";

fn claude_store(root: &Path) -> std::path::PathBuf {
    let lines = [
        serde_json::json!({"type":"user","sessionId":"synthetic-cli","uuid":"u1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":format!("deploy with token ghp_{SECRET_TAIL}")}}),
        serde_json::json!({"type":"assistant","sessionId":"synthetic-cli","uuid":"a1","timestamp":"2026-11-20T10:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"synthetic answer"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"echo synthetic"}}]}}),
        serde_json::json!({"type":"user","sessionId":"synthetic-cli","uuid":"r1","timestamp":"2026-11-20T10:00:03Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":RESULT_MARKER}]}}),
        serde_json::json!({"type":"user","sessionId":"synthetic-cli","uuid":"u2","timestamp":"2026-11-20T10:00:04Z","message":{"role":"user","content":"synthetic follow-up"}}),
    ];
    let path = root.join(".claude/projects/synthetic/session.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )
    .unwrap();
    path
}

fn transcript(source: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["investigate", "transcript", "--source"])
        .arg(source)
        .args(["--client", "claude", "--source-id", "claude.projects"])
        .args(extra)
        .output()
        .unwrap()
}

fn lines(output: &std::process::Output) -> Vec<Value> {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn transcript_exports_a_complete_redacted_page() {
    let temp = tempdir().unwrap();
    let store = claude_store(temp.path());
    let output = transcript(&store, &[]);
    assert!(output.status.success(), "status");
    let records = lines(&output);
    let kinds: Vec<&str> = records
        .iter()
        .map(|record| record["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "user_message",
            "assistant_message",
            "tool_call",
            "user_message"
        ]
    );
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(!stdout.contains(SECRET_TAIL), "stdout: secret");
    assert!(!stdout.contains(RESULT_MARKER), "stdout: result body");
    assert!(
        records
            .iter()
            .all(|record| record["session_id"] == "synthetic-cli"),
        "session_id"
    );
    assert!(
        records.iter().all(|record| record["imported"] == false),
        "imported flag"
    );
    assert!(
        stderr(&output).contains("complete: 4 records"),
        "stderr: status"
    );

    // Tool results are opt-in.
    let output = transcript(&store, &["--include-tool-results"]);
    assert!(output.status.success(), "status with results");
    let records = lines(&output);
    assert!(
        records.iter().any(|record| record["kind"] == "tool_result"
            && record["text"].as_str().unwrap().contains(RESULT_MARKER)),
        "result present when enabled"
    );
    let mark = "output_in_user_message";
    assert!(records.iter().all(|record| record.get(mark).is_none()));

    // Output in a user message is marked.
    let line = serde_json::json!({"type":"user","sessionId":"synthetic-cli","uuid":"u3","timestamp":"2026-11-20T10:00:05Z","message":{"role":"user","content":"typed\n<bash-stdout>synthetic</bash-stdout>"}});
    let body = fs::read_to_string(&store).unwrap();
    fs::write(&store, format!("{body}{line}\n")).unwrap();
    let records = lines(&transcript(&store, &["--include-tool-results"]));
    assert_eq!(records.last().unwrap()["kind"], "tool_result");
    assert_eq!(records.last().unwrap()[mark], true);
}

#[test]
fn transcript_pages_name_their_continuation() {
    let temp = tempdir().unwrap();
    let store = claude_store(temp.path());
    let mut extra = vec!["--max-records".to_owned(), "3".to_owned()];
    let first = transcript(
        &store,
        &extra.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert!(first.status.success(), "first status");
    assert_eq!(lines(&first).len(), 3);
    let status = stderr(&first);
    let continuation = status
        .split("continue with ")
        .nth(1)
        .expect("continuation named")
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(continuation[0], "--after-ordinal");
    assert_eq!(continuation[2], "--after-key");
    extra.extend(continuation);
    let second = transcript(
        &store,
        &extra.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert!(second.status.success(), "second status");
    let records = lines(&second);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["text"], "synthetic follow-up");
    assert!(
        stderr(&second).contains("complete: 1 records"),
        "second status line"
    );

    // The JSON page document carries the same cursor.
    let json = transcript(&store, &["--max-records", "3", "--json"]);
    assert!(json.status.success(), "json status");
    let document: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(document["has_more"], true);
    assert_eq!(document["records"].as_array().unwrap().len(), 3);
    assert_eq!(
        document["next_after_ordinal"],
        document["records"][2]["ordinal"]
    );
    assert_eq!(
        document["next_after_record_key"],
        document["records"][2]["record_key"]
    );

    // A changed cursor record fails with its closed code.
    let changed = transcript(
        &store,
        &[
            "--after-ordinal",
            "0",
            "--after-key",
            "rec:v1:sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ],
    );
    assert_eq!(changed.status.code(), Some(1));
    assert!(
        stderr(&changed).contains("session_record_cursor_changed"),
        "cursor code"
    );
}

#[cfg(unix)]
#[test]
fn transcript_refuses_a_link_under_the_root_with_its_code() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    let outside = temp.path().join("synthetic-outside");
    let target = claude_store(&outside);
    let link = root.join(".claude/projects/synthetic/linked.jsonl");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["investigate", "transcript", "--root"])
        .arg(&root)
        .arg("--source")
        .arg(&link)
        .args(["--client", "claude", "--source-id", "claude.projects"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "stdout");
    let message = stderr(&output);
    assert!(message.contains("non_regular_source"), "code");
    assert!(!message.contains("synthetic-outside"), "stderr: path");

    // A missing source fails with its code too.
    let output = transcript(&root.join("synthetic-missing.jsonl"), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("source_missing"), "missing code");
}

#[test]
fn transcript_finds_the_session_under_a_root() {
    let temp = tempdir().unwrap();
    claude_store(temp.path());
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["investigate", "transcript", "--root"])
        .arg(temp.path())
        .args(["--session", "synthetic-cli", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "status");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["source_id"], "claude.projects");
    assert_eq!(document["has_more"], false);
    assert_eq!(document["records"].as_array().unwrap().len(), 4);

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["investigate", "transcript", "--root"])
        .arg(temp.path())
        .args(["--session", "synthetic-absent"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

/// One unreadable store does not hide a session another source holds, with an
/// explicit root or the default one. It is named on stderr, without its path.
#[test]
fn transcript_finds_the_session_beside_an_unreadable_store() {
    let temp = tempdir().unwrap();
    let home = temp.path().join("synthetic-home");
    let session = claude_store(&home);
    let store = home.join(".local/share/opencode/opencode-old.db");
    fs::create_dir_all(store.parent().unwrap()).unwrap();
    let retired = temp.path().join("retired.db");
    rusqlite::Connection::open(&retired)
        .unwrap()
        .execute_batch(
            "CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_updated INTEGER,
                 data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT,
                 time_updated INTEGER, data TEXT);",
        )
        .unwrap();
    let run = |root: &Path, session: &str| {
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("XDG_DATA_HOME")
            .env_remove("OPENCODE_DB")
            .current_dir(temp.path())
            .args(["investigate", "transcript", "--root"])
            .arg(root)
            .args(["--session", session])
            .output()
            .unwrap()
    };
    for (kind, content) in [
        ("empty", Vec::new()),
        ("damaged", b"synthetic bytes that are no database".to_vec()),
        ("older format", fs::read(&retired).unwrap()),
    ] {
        fs::write(&store, content).unwrap();
        for root in [home.as_path(), Path::new(".")] {
            let output = run(root, "synthetic-cli");
            let message = stderr(&output);
            assert!(output.status.success(), "{kind}: {message}");
            assert_eq!(lines(&output).len(), 4, "{kind}");
            assert!(message.contains("warning"), "{kind}: {message}");
            assert!(message.contains("opencode.sqlite"), "{kind}: {message}");
            assert!(!message.contains("synthetic-home"), "{kind}: path");
            assert!(!message.contains("opencode-old"), "{kind}: name");

            // Without a match, the store that could not be read is the answer.
            let output = run(root, "synthetic-absent");
            assert_eq!(output.status.code(), Some(1), "{kind}");
            assert!(output.stdout.is_empty(), "{kind}");
            let message = stderr(&output);
            assert!(
                message.contains("investigate transcript failed"),
                "{kind}: {message}"
            );
        }
    }
    // Two readable sources that hold the session stay ambiguous.
    fs::copy(&session, session.with_file_name("copy.jsonl")).unwrap();
    let output = run(&home, "synthetic-cli");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("several discovered sources"));
}

/// An id that is not all lowercase is reported as a hash; `--session` takes
/// both forms.
#[test]
fn transcript_finds_a_session_by_its_raw_and_its_reported_id() {
    const SESSION: &str = "ses_synthetic0001MixedCaseId";
    let temp = tempdir().unwrap();
    let path = claude_store(temp.path());
    let store = fs::read_to_string(&path).unwrap();
    fs::write(&path, store.replace("synthetic-cli", SESSION)).unwrap();
    let reported = lines(&transcript(&path, &[]))[0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(reported, SESSION);
    for session in [SESSION, &reported] {
        let direct = transcript(&path, &["--session", session]);
        let discovered = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["investigate", "transcript", "--root"])
            .arg(temp.path())
            .args(["--session", session])
            .output()
            .unwrap();
        for output in [direct, discovered] {
            assert!(output.status.success(), "{session}: status");
            assert_eq!(lines(&output).len(), 4, "{session}: records");
        }
    }
}

/// An OpenClaw agent store with a compressed row between two prompts.
#[test]
fn transcript_reads_an_openclaw_agent_store_session_under_a_root() {
    const SESSION: &str = "0b5d6c1e-0000-7000-8000-0000000000c1";
    let temp = tempdir().unwrap();
    let path = temp
        .path()
        .join(".openclaw/agents/main/agent/openclaw-agent.sqlite");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             PRIMARY KEY (session_id, seq)) STRICT;",
        )
        .unwrap();
    let user = |seq: i64, text: String| {
        serde_json::json!({"type":"message","id":format!("e{seq}"),"parentId":null,
            "timestamp":"2026-11-29T10:00:01.000Z",
            "message":{"role":"user","content":text,"timestamp":seq}})
        .to_string()
    };
    for (seq, json, zstd) in [
        (
            0,
            Some(
                serde_json::json!({"type":"session","version":3,"id":SESSION,
                "timestamp":"2026-11-29T10:00:00.000Z","cwd":"/synthetic"})
                .to_string(),
            ),
            None,
        ),
        (
            1,
            Some(user(1, format!("deploy with token ghp_{SECRET_TAIL}"))),
            None,
        ),
        (2, None, Some(vec![0x28u8, 0xb5, 0x2f, 0xfd])),
        (3, Some(user(3, "synthetic follow-up".to_owned())), None),
    ] {
        connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at, event_zstd) \
                 VALUES (?1, ?2, ?3, 0, ?4)",
                rusqlite::params![SESSION, seq, json, zstd],
            )
            .unwrap();
    }
    drop(connection);
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["investigate", "transcript", "--root"])
        .arg(temp.path())
        .args(["--session", SESSION, "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "status");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["source_id"], "openclaw.sqlite");
    assert_eq!(document["has_more"], false);
    assert_eq!(document["quarantined_units"], 1);
    let records = document["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["text"], "synthetic follow-up");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(SECRET_TAIL),
        "stdout: secret"
    );
}
