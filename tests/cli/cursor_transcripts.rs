//! Cursor transcripts (experimental, opt-in) through the CLI.
//!
//! Cursor writes a transcript whole again when a conversation goes on. Its
//! lines have no ID and no time, so a call is known by its session, its place
//! and what it says.

use super::*;

const COMMAND: &str = "printf synthetic-v2-command-marker";
const OPT_IN: [&str; 2] = ["--experimental-client", "cursor"];
const SESSION: &str = "00000000-0000-4000-8000-0000000000a1";

struct Transcript {
    h: Harness,
    file: std::path::PathBuf,
}

impl Transcript {
    fn new() -> Self {
        let h = Harness::new();
        let file = h.root.join(format!(
            ".cursor/projects/synthetic/agent-transcripts/{SESSION}/{SESSION}.jsonl"
        ));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        Self { h, file }
    }

    /// The commands of each detection of a scan after the file was replaced.
    fn scan(&self, lines: &[Value]) -> Vec<Vec<String>> {
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let next = self.file.with_extension("next");
        fs::write(&next, text).unwrap();
        fs::rename(next, &self.file).unwrap();
        repeat_alerts::new_detections(&self.h, "cursor", &OPT_IN)
    }
}

fn user(text: &str) -> Value {
    serde_json::json!({"role": "user",
        "message": {"content": [{"type": "text", "text": text}]}})
}

fn shell(command: &str) -> Value {
    serde_json::json!({"role": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "Shell", "input": {"command": command}}]}})
}

fn turn_ended() -> Value {
    serde_json::json!({"type": "turn_ended", "status": "success"})
}

#[test]
fn a_transcript_written_again_repeats_nothing_and_hides_no_new_call() {
    let transcript = Transcript::new();
    let first = format!("{COMMAND} first");
    let mut lines = vec![user("one"), shell(&first), turn_ended()];
    let found = transcript.scan(&lines);
    assert_eq!(found.len(), 1);
    assert!(found[0].contains(&first));
    assert!(transcript.scan(&lines).is_empty(), "the same again");

    lines.extend([user("two"), shell("true"), turn_ended()]);
    assert!(transcript.scan(&lines).is_empty(), "grown, nothing in it");

    lines[0] = user("one, as a summary");
    assert!(
        transcript.scan(&lines).is_empty(),
        "an earlier line changed"
    );

    let second = format!("{COMMAND} second");
    lines[0] = user("one, once more");
    lines.extend([user("three"), shell(&second), turn_ended()]);
    let found = transcript.scan(&lines);
    assert_eq!(found.len(), 1, "a new call, and an earlier line changed");
    assert!(found[0].contains(&second));
    assert!(transcript.scan(&lines).is_empty());

    let changed = format!("{COMMAND} changed");
    lines[4] = shell(&changed);
    let found = transcript.scan(&lines);
    assert_eq!(found.len(), 1, "an earlier call changed");
    assert!(found[0].contains(&changed));

    // The same words are another call.
    lines.push(shell(&first));
    assert_eq!(transcript.scan(&lines).len(), 1, "an identical call");
    assert!(transcript.scan(&lines).is_empty());

    // A line more or less before the calls moves each. Without an ID or a time a
    // moved call could be a new one, so the session is reported once more.
    lines.remove(0);
    assert_eq!(transcript.scan(&lines).len(), 1, "an earlier line gone");
    assert!(transcript.scan(&lines).is_empty());
    lines.insert(0, user("a line"));
    lines.insert(0, user("and another"));
    assert_eq!(transcript.scan(&lines).len(), 1, "an earlier line more");
    assert!(transcript.scan(&lines).is_empty());
}

/// The fixture store: a piped download, its benign twin with a damaged and an
/// unknown line, and a subagent.
#[test]
fn the_cursor_fixture_store_is_read_whole() {
    let h = Harness::new();
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--allow-fixtures", "--no-local-config"])
        .args(["--root", "tests/fixtures/session_stores"])
        .args(["--client", "cursor"])
        .args(OPT_IN)
        .arg("--state-path")
        .arg(&h.state)
        .arg("--log-path")
        .arg(&h.log)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["source_counts"],
        serde_json::json!({"cursor.jsonl": 3})
    );
    let processing = &summary["source_processing"];
    assert_eq!(processing["unclassified_tool_calls"], 0);
    assert_eq!(processing["tool_operand_drift"], 0);
    let units = processing["quarantined_units"].as_array().unwrap();
    let mut codes: Vec<_> = units
        .iter()
        .map(|unit| unit["code"].as_str().unwrap())
        .collect();
    codes.sort_unstable();
    assert_eq!(codes, ["unknown_discriminator", "unreadable_record"]);

    let events = h.events();
    let mut found: Vec<_> = events
        .iter()
        .filter(|event| event["event_type"] == "detection" && event["severity"] != "informational")
        .map(|event| {
            let session = event["session_id"].as_str().unwrap();
            (session, event["rule_ids"].to_string())
        })
        .collect();
    found.sort_unstable();
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].0, "00000000-0000-4000-8000-00000000ca01");
    assert!(found[0].1.contains("chain.download_then_execute"));
    // The subagent, under its own ID.
    assert_eq!(found[1].0, "00000000-0000-4000-8000-00000000ca03");
    assert!(found[1].1.contains("credential.cloud_harvest"));
}
