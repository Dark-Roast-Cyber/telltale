//! A record, a row or a session that holds more than its retained budget loses
//! the long values of its calls, reported, and no call. Every store is
//! synthetic; commands are data and nothing runs them.

use super::every_store::{DOWNLOAD, SESSION, Stored, bundled, downloads, opencode_store};
use super::*;

/// An OpenCode session of one message with a completed `tool` call for each
/// (tool, command).
fn opencode_message(calls: &[(&str, String)]) -> Stored {
    let time = json!({"created":1_775_000_000_000_i64,"ran":1,"completed":2});
    let calls = calls.iter().enumerate().map(|(index, (tool, command))| {
        json!({"type":"tool","id":format!("call-{index}"),"name":tool,"executed":true,"time":time,
            "state":{"status":"completed","input":{"command":command},"metadata":{},
                "content":[{"type":"text","text":"done"}]}})
    });
    let calls = calls.collect::<Vec<_>>();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("opencode.db");
    let data =
        json!({"agent":"build","model":{"id":"m","providerID":"p"},"content":calls,"time":time});
    opencode_store(&path, &[("assistant", data)]);
    let store = source(
        ClientId::OpenCode,
        "opencode.sqlite",
        SourceKind::Sqlite,
        path,
    );
    Stored::new("opencode.sqlite", store, root).with_session(SESSION)
}

/// The short call beside them is read, and what the others lost is reported.
fn check(store: &Stored, calls: usize) {
    let scan = store.scan(&bundled());
    assert!(
        scan.failure().is_none(),
        "{}: {:?}",
        store.label,
        scan.failure()
    );
    assert!(scan.quarantined().is_empty(), "{}", store.label);
    assert!(!scan.bounded_units().is_empty(), "{}", store.label);
    assert!(downloads(&scan) > 0, "{}", store.label);
    let page = store.records();
    assert_eq!(page.quarantined_units(), 0, "{}", store.label);
    let records = page.records().iter();
    let requested = records.filter(|record| record.kind() == SessionRecordKind::ToolCall);
    assert_eq!(requested.count(), calls, "{}", store.label);
}

#[test]
fn long_commands_in_one_opencode_message_hide_no_other() {
    let mut calls = vec![("shell", "true synthetic words\n".repeat(2_850)); 40];
    calls.push(("shell", DOWNLOAD.to_owned()));
    check(&opencode_message(&calls), 41);
}

/// Nor do those of a tool no table declares.
#[test]
fn long_mcp_arguments_in_one_opencode_message_hide_no_command() {
    let mut calls = vec![
        (
            "mcp__synthetic__shell",
            "true synthetic words\n".repeat(2_850)
        );
        40
    ];
    calls.push((
        "shell",
        format!("{}{DOWNLOAD}", "true synthetic words\n".repeat(1_000)),
    ));
    check(&opencode_message(&calls), 41);
}
