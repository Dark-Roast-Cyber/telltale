//! Steps of one OpenCode session that routine scans see apart, with the bundled
//! rules. Commands are text in a store and never run.

use super::*;

const HARVEST: &str = "cat ~/.aws/credentials";
const SECOND: i64 = 1_000;

struct Steps {
    harness: Harness,
    writer: Connection,
}

impl Steps {
    fn new() -> Self {
        let harness = Harness::new();
        fs::remove_file(&harness.rules).unwrap();
        let writer = Connection::open(&harness.database).unwrap();
        writer.execute_batch(SESSION_SCHEMA).unwrap();
        session(&writer, "ses_steps");
        session(&writer, "ses_other");
        Self { harness, writer }
    }

    /// Writes message `seq` again, or for the first time.
    fn write(&self, seq: i64, updated: i64, call: Value) {
        let id = format!("msg_{seq}");
        let sql = "delete from session_message where id = ?1";
        self.writer.execute(sql, [&id]).unwrap();
        message(
            &self.writer,
            &id,
            "ses_steps",
            seq,
            updated,
            assistant(call),
        );
    }

    /// The rules of each detection that one more scan writes.
    fn scan(&self) -> Vec<Vec<String>> {
        let seen = fs::read_to_string(&self.harness.log)
            .unwrap_or_default()
            .lines()
            .count();
        self.harness.successful();
        let events = self.harness.events();
        let new = events[seen..].iter();
        new.filter(|event| event["event_type"] == "detection")
            .map(|event| serde_json::from_value(event["rule_ids"].clone()).unwrap())
            .collect()
    }
}

/// A call with its own times: asked at `asked`, run at once and, if it `ended`,
/// with that output four seconds later.
fn call(name: &str, id: &str, command: &str, asked: i64, ended: Option<&str>) -> Value {
    let state = match ended {
        None => serde_json::json!({"status": "running", "metadata": {}}),
        Some(output) => serde_json::json!({
            "status": "completed", "content": [{"type": "text", "text": output}],
            "metadata": {"status": "exited", "exit": 0, "truncated": false}
        }),
    };
    let mut call = bash(id, command, state);
    call["name"] = name.into();
    call["time"] = serde_json::json!({"created": asked, "ran": asked + 1});
    if ended.is_some() {
        call["time"]["completed"] = (asked + 4 * SECOND).into();
    }
    call
}

/// One scan sees the call run and the next that it ended. Only what the end adds is
/// news, and so is the same command in another call.
#[test]
fn a_command_is_reported_once_while_it_runs_and_after_it_ended() {
    // A shell call and one of a tool that is no shell.
    for name in ["shell", "notes_run"] {
        let steps = Steps::new();
        steps.write(1, T0, call(name, "one", HARVEST, T0, None));
        assert_eq!(steps.scan().len(), 1, "{name}");
        let end = T0 + 4 * SECOND;
        steps.write(1, end, call(name, "one", HARVEST, T0, Some("ok")));
        assert_eq!(steps.scan(), Vec::<Vec<String>>::new(), "{name}");
        // The call is written again with a result that a rule finds.
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----";
        steps.write(1, end + SECOND, call(name, "one", HARVEST, T0, Some(key)));
        assert_eq!(steps.scan().len(), 1, "{name}: result");
        steps.write(
            1,
            end + 2 * SECOND,
            call(name, "one", &format!("{HARVEST} "), T0, Some(key)),
        );
        assert_eq!(steps.scan().len(), 1, "{name}: changed");
        let asked = end + 9 * SECOND;
        steps.write(2, asked, call(name, "two", HARVEST, asked, None));
        assert_eq!(steps.scan().len(), 1, "{name}: again");
        steps.write(
            2,
            asked + 4 * SECOND,
            call(name, "two", HARVEST, asked, Some("ok")),
        );
        assert_eq!(steps.scan().len(), 0, "{name}: again, ended");
    }
}
