//! A secret in quotes inside a word of a command, and in the argv that a client records.
use super::*;

/// The value `VALUE` of a secret in quotes, and what stands behind it.
const QUOTED_VALUES: &[&str] = &[
    "export DB_PASSWORD='VALUE'; ",
    "export DB_PASSWORD='VALUE two VALUE'; ",
    "tool --password 'VALUE two VALUE'; ",
    "tool --password='VALUE two VALUE'; ",
    "export DB_PASSWORD='one\nVALUE\nVALUE two'; ",
    "export DB_PASSWORD='it'\\''s VALUE two'; ",
    "curl -d '{\"password\": \"VALUE two\"}' h1; ",
    "curl -H 'X-Token: VALUE' h1; ",
];

/// People and agents write a command for another shell as one word.
#[test]
fn a_value_in_quotes_inside_a_word_is_in_no_output_of_a_command() {
    let own = [r"'\''", r#"'"'"'"#];
    for command in QUOTED_VALUES {
        let script = command.replace("VALUE", VALUE);
        for quote in own {
            let word = |script: &str| format!("'{}'", script.replace('\'', quote));
            let one = format!("bash -c {}", word(&script));
            assert_secret_is_masked(&format!("{one}; {DOWNLOAD}"));
            assert_secret_is_masked(&format!("ssh h1 {}; {DOWNLOAD}", word(&one)));
        }
    }
}

/// Codex records the argv of a command, which is read as one line: in its shell call, and
/// in the item of a finished command. Others record the line itself.
#[test]
fn a_value_in_a_command_that_codex_records_is_in_no_output() {
    let time = "2026-11-20T10:00:02Z";
    let meta = json!({"timestamp": time, "type": "session_meta", "payload": {"id": "synthetic",
        "timestamp": time, "cwd": "/synthetic", "originator": "synthetic",
        "cli_version": "0.40.0", "source": "cli"}});
    for command in QUOTED_VALUES {
        let script = format!("{}{DOWNLOAD}", command.replace("VALUE", VALUE));
        let argv = json!(["bash", "-lc", script]);
        let line = format!("bash -lc '{}'", script.replace('\'', r"'\''"));
        let arguments = json!({"cmd": line}).to_string();
        for (has_request, payload_type, payload) in [
            (
                true,
                "response_item",
                json!({"type": "local_shell_call", "call_id": "call-1",
                "status": "completed", "action": {"type": "exec", "command": argv}}),
            ),
            (
                true,
                "response_item",
                json!({"type": "function_call", "name": "exec_command",
                "call_id": "call-1", "arguments": arguments}),
            ),
            // The end of a command is no action.
            (
                false,
                "event_msg",
                json!({"type": "item_completed", "thread_id": "synthetic",
                "turn_id": "turn-1", "completed_at_ms": 1_795_168_802_000_i64,
                "item": {"type": "CommandExecution", "id": "call-1", "command": argv,
                    "cwd": "/synthetic", "status": "completed", "exit_code": 0,
                    "aggregated_output": ""}}),
            ),
        ] {
            let entry = json!({"timestamp": time, "type": payload_type, "ordinal": 2,
                "payload": payload});
            let codex = (ClientId::Codex, "codex.sessions");
            for (output, records) in outputs_of(codex, &format!("{meta}\n{entry}\n"), None) {
                if output.starts_with("action") && !has_request {
                    continue;
                }
                assert_value_is_masked(output, &records, &script);
            }
        }
    }
}

/// `records` of `output` about `command` show its download and not its secret.
fn assert_value_is_masked(output: &str, records: &[String], command: &str) {
    let shows = |text: &str| records.iter().any(|record| record.contains(text));
    assert!(!shows(VALUE), "{output} shows the value: {command}");
    if !output.ends_with("session record") {
        assert!(shows("| bash"), "{output} hides the download: {command}");
    }
}

#[cfg(feature = "opencode-sqlite")]
#[test]
fn a_value_in_a_command_that_opencode_records_is_in_no_output() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("opencode.db");
    let store = rusqlite::Connection::open(&path).unwrap();
    store
        .execute_batch(
            "create table session_v2 (id text primary key, agent text, model text);
             create table session_message (id text primary key, session_id text not null,
               type text not null, seq integer not null, time_created integer not null,
               time_updated integer not null, data text not null);
             create unique index session_message_session_seq_idx
               on session_message (session_id, seq);
             insert into session_v2 values ('synthetic', null, null);",
        )
        .unwrap();
    let line = |command: &&str| {
        let script = format!("{}{DOWNLOAD}", command.replace("VALUE", VALUE));
        format!("bash -lc '{}'", script.replace('\'', r"'\''"))
    };
    let calls = QUOTED_VALUES
        .iter()
        .map(line)
        .enumerate()
        .map(|(at, line)| {
            json!({"type": "tool", "id": format!("call-{at}"), "name": "shell", "executed": true,
            "native": {}, "time": {"created": 1, "ran": 1, "completed": 2},
            "state": {"status": "completed", "input": {"command": line}, "metadata": {},
                "content": []}})
        });
    let calls: Vec<_> = calls.collect();
    let data = json!({"time": {"created": 1, "completed": 2}, "agent": "build", "native": {},
        "model": {"id": "synthetic-model", "providerID": "synthetic"}, "content": calls});
    store
        .execute(
            "insert into session_message values ('m1', 'synthetic', 'assistant', 1, 1, 1, ?1)",
            [data.to_string()],
        )
        .unwrap();
    drop(store);
    let source = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".into(),
        path,
    };
    for (output, records) in source_outputs(&source, None) {
        assert_value_is_masked(output, &records, "each of them");
    }
}

/// Codex wrote the argv of a call as JSON text, of which rules read the words as one
/// command.
#[test]
fn a_value_in_an_argv_in_json_text_is_in_no_output() {
    let time = "2026-11-20T10:00:02Z";
    let meta = json!({"timestamp": time, "type": "session_meta", "payload": {"id": "synthetic",
        "timestamp": time, "cwd": "/synthetic", "originator": "synthetic",
        "cli_version": "0.40.0", "source": "cli"}});
    let run = format!("API_TOKEN='{VALUE}' tool; {DOWNLOAD}");
    for argv in [
        json!(["bash", "-lc", run]),
        json!(["env", format!("API_TOKEN={VALUE}"), "bash", "-c", DOWNLOAD]),
        json!([
            "curl",
            "-u",
            format!("ann:{VALUE}"),
            "-o",
            "a",
            "https://d.example.invalid"
        ]),
        json!(["tool", "--password", VALUE, ";", "bash", "-c", DOWNLOAD]),
    ]
    .into_iter()
    .chain([3, 9, 10, 12].into_iter().flat_map(|lines| {
        // Of many lines, of which each would show it, as a command of one string has it.
        let continued = vec![VALUE; lines].join("\\\n");
        let body = format!("{{\"password\": \"{}\"}}", vec![VALUE; lines].join("\n"));
        let run = format!("API_TOKEN='{continued}' tool; {DOWNLOAD}");
        [
            json!(["bash", "-lc", run]),
            json!([
                "/bin/zsh",
                "-c",
                format!("tool --password '{continued}'; {DOWNLOAD}")
            ]),
            json!([
                "sh",
                "-c",
                format!("curl -d '{body}' https://x.example.invalid; {DOWNLOAD}")
            ]),
            json!(["sudo", "bash", "-c", run]),
            json!(["bash", "-c", run, "name"]),
        ]
    })) {
        let arguments = json!({"command": argv}).to_string();
        let call = json!({"timestamp": time, "type": "response_item", "payload": {
            "type": "function_call", "name": "shell", "call_id": "call-1",
            "arguments": arguments}});
        let codex = (ClientId::Codex, "codex.sessions");
        for (output, records) in outputs_of(codex, &format!("{meta}\n{call}\n"), None) {
            assert!(!records.is_empty(), "{output}: no record for {argv}");
            for record in &records {
                assert!(!record.contains(VALUE), "{output} shows it: {record}");
            }
        }
    }
}
