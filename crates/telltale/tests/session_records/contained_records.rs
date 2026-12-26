//! A call id, tool name, session id, entry id or model value no harness writes
//! costs itself: its record is still evaluated, the source is reported as
//! partial and every other record is read as before. Every store is synthetic.

use super::every_store::{DOWNLOAD, SESSION, Stored, bundled, call_texts, downloads, stores};
use super::*;
use rusqlite::Connection;
use telltale_core::{SourceCoverage, SourceScan};

/// Three calls, each a download that is executed: before the changed record, in
/// it and after it.
pub(super) fn attacked() -> Vec<Stored> {
    let call = |n: usize| json!({"command":format!("echo {n}; {DOWNLOAD}")});
    stores("synthetic prompt", &[call(0), call(1), call(2)])
}

/// Values a field that holds a short text cannot hold. `None` removes the field.
fn unusable() -> Vec<(&'static str, Option<Value>)> {
    vec![
        ("missing", None),
        ("null", Some(Value::Null)),
        ("empty", Some(json!(""))),
        ("number", Some(json!(5))),
        ("object", Some(json!({"a":[1]}))),
        ("long", Some(json!("x".repeat(5_000)))),
        ("line break", Some(json!("a\nb"))),
    ]
}

/// Values that are texts, but that no identity can be made of.
fn unsafe_ids() -> Vec<(&'static str, Option<Value>)> {
    ["a/b", "a\\b", "../x", "call-1\n", "a\rb"]
        .into_iter()
        .map(|id| ("unsafe", Some(json!(id))))
        .collect()
}

/// Gives every JSON record of the store to `edit` with its position.
pub(super) fn edit(store: &Stored, mut edit: impl FnMut(usize, &mut Value)) {
    let path = &store.source.path;
    if store.session.is_none() {
        let mut lines: Vec<Value> = fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for (index, line) in lines.iter_mut().enumerate() {
            edit(index, line);
        }
        fs::write(path, jsonl(&lines)).unwrap();
        return;
    }
    let (table, column) = sqlite_names(store);
    let connection = Connection::open(path).unwrap();
    let rows: Vec<(i64, String)> = connection
        .prepare(&format!("select seq, {column} from {table} order by seq"))
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (index, (seq, text)) in rows.into_iter().enumerate() {
        let mut value = serde_json::from_str(&text).unwrap();
        edit(index, &mut value);
        connection
            .execute(
                &format!("update {table} set {column} = ?1 where seq = ?2"),
                rusqlite::params![value.to_string(), seq],
            )
            .unwrap();
    }
}

fn sqlite_names(store: &Stored) -> (&'static str, &'static str) {
    match store.label {
        "openclaw.sqlite" => ("transcript_events", "event_json"),
        _ => ("session_message", "data"),
    }
}

fn set(object: &mut serde_json::Map<String, Value>, key: &str, value: &Option<Value>) {
    match value {
        Some(value) => object.insert(key.to_owned(), value.clone()),
        None => object.remove(key),
    };
}

/// Changes `field` ("id" or "name") of the call whose id is `call-1`, under the
/// key its store gives it.
fn change_call(value: &mut Value, field: &str, to: &Option<Value>) -> usize {
    match value {
        Value::Object(object) => {
            let key = ["call_id", "toolCallId", "tool_call_id", "id"]
                .into_iter()
                .find(|key| object.get(*key) == Some(&json!("call-1")));
            if let Some(key) = key {
                set(object, if field == "id" { key } else { "name" }, to);
                return 1;
            }
            object
                .values_mut()
                .map(|value| change_call(value, field, to))
                .sum()
        }
        Value::Array(items) => items
            .iter_mut()
            .map(|value| change_call(value, field, to))
            .sum(),
        _ => 0,
    }
}

/// The sessions detections are reported in. Every event is a valid Event 3.0
/// record, and every action a valid action record.
pub(super) fn detected_sessions(label: &str, scan: &SourceScan) -> Vec<String> {
    for record in scan.action_records_v2() {
        record
            .validate()
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
    }
    let mut sessions = Vec::new();
    for event in &scan.events {
        let text = serde_json::to_string(event).unwrap();
        telltale_core::Event3Record::from_json_str(&text)
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        if event.event_type == "detection" {
            sessions.push(event.session_id.clone());
        }
    }
    sessions.sort();
    sessions.dedup();
    sessions
}

/// The source is read, with `codes` reported, and partial exactly when there
/// are any.
pub(super) fn assert_contained(label: &str, scan: &SourceScan, codes: &[&str]) {
    assert!(scan.failure().is_none(), "{label}: {:?}", scan.failure());
    let found: Vec<_> = scan.quarantined().iter().map(|unit| unit.code).collect();
    assert_eq!(found, codes, "{label}");
    // An OpenCode store is read in windows and never counts as whole.
    let partial = !codes.is_empty() || scan.coverage() == Some(SourceCoverage::Partial);
    let expected = if partial {
        SourceCoverage::Partial
    } else {
        SourceCoverage::WholeSource
    };
    assert_eq!(scan.coverage(), Some(expected), "{label}");
    assert!(
        label.starts_with("opencode") || partial != codes.is_empty(),
        "{label}"
    );
}

/// Stores whose harness always writes a call's id and tool name. In the others
/// a call may lack either, and reads as complete without.
fn always_named(store: &Stored) -> bool {
    matches!(
        store.label,
        "claude.projects" | "copilot.session_events" | "opencode.sqlite"
    )
}

/// How a call with this ID or name is listed. A length is a bound of Telltale's
/// and no damage, except where it failed a file before. A call that names no content block keeps an ID of any length.
fn call_code(store: &Stored, field: &str, kind: &str) -> Option<&'static str> {
    let copilot = store.label == "copilot.session_events";
    let in_a_block = matches!(
        store.label,
        "claude.projects" | "pi.sessions" | "openclaw.sqlite"
    );
    match (field, kind) {
        ("id", "long") if !in_a_block => None,
        // Such a name failed the whole file.
        ("name", "long") if matches!(store.label, "openclaw.agents" | "qwen.projects") => {
            Some("unusable_tool_name")
        }
        (_, "long") => Some("unbounded_value"),
        _ if copilot => Some("invalid_copilot_tool_request"),
        ("name", "line break") if store.label == "opencode.sqlite" => Some("invalid_body"),
        ("id", _) => Some("unusable_call_id"),
        _ => Some("unusable_tool_name"),
    }
}

#[test]
fn a_call_with_an_unusable_id_or_name_is_still_evaluated() {
    let pipeline = bundled();
    let blank = ("blank", Some(json!("   ")));
    let ids = unusable().into_iter().chain(unsafe_ids());
    let names = unusable().into_iter().chain([blank]);
    let changes = ids
        .map(|value| ("id", value))
        .chain(names.map(|value| ("name", value)));
    for (field, (kind, value)) in changes {
        for store in attacked() {
            let label = format!("{} {field} {kind} {value:.40?}", store.label);
            let mut changed = 0;
            edit(&store, |_, record| {
                changed += change_call(record, field, &value);
            });
            assert_eq!(changed, 1, "{label}");
            let absent = matches!(value, None | Some(Value::Null)) && !always_named(&store);
            let codes = call_code(&store, field, kind).filter(|_| !absent);
            let codes = codes.as_slice();
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, codes);
            assert_eq!(downloads(&scan), 3, "{label}");
            assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
            let page = store.records();
            assert_eq!(call_texts(&page).len(), 3, "{label}");
            assert_eq!(page.quarantined_units(), codes.len(), "{label}");
        }
    }
}

/// Two names in a call's arguments that are one in a canonical object: every
/// value stays, under that name, and the command beside them is read as ever.
#[test]
fn names_that_become_one_cost_a_call_none_of_its_values() {
    let pipeline = bundled();
    let (composed, decomposed) = ("caf\u{e9}", "cafe\u{301}");
    let twins = json!({composed:"first-value",decomposed:"second-value"});
    for (place, extra) in [
        ("top", twins.clone()),
        ("nested", json!({"env":twins})),
        ("listed", json!({"steps":[twins]})),
    ] {
        let call = |n: usize| json!({"command":format!("echo {n}; {DOWNLOAD}")});
        let mut middle = call(1);
        let members = middle.as_object_mut().unwrap();
        members.extend(extra.as_object().unwrap().clone());
        for store in stores("synthetic prompt", &[call(0), middle, call(2)]) {
            let label = format!("{} {place}", store.label);
            // Codex writes arguments as text, in which both names have room.
            let codes: &[_] = match store.label {
                "codex.sessions" => &[],
                _ => &["colliding_names"],
            };
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, codes);
            assert_eq!(downloads(&scan), 3, "{label}");
            assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
            let page = store.records();
            let texts = call_texts(&page);
            assert_eq!(texts.len(), 3, "{label}");
            for value in ["echo 1", "first-value", "second-value"] {
                assert!(texts[1].contains(value), "{label} {value}: {}", texts[1]);
            }
        }
    }
}

/// Stores every record of which states its session; in the others the first
/// record states it for all.
fn states_session_per_record(store: &Stored) -> bool {
    !matches!(
        store.label,
        "codex.sessions" | "copilot.session_events" | "pi.sessions"
    )
}

/// Gives the third record, the call in the middle, another session id. SQLite
/// stores hold it in a column of text.
fn change_session(store: &Stored, to: &Option<Value>) -> bool {
    if store.session.is_none() {
        let per_record = states_session_per_record(store);
        edit(store, |index, record| {
            if per_record && index == 2 {
                set(record.as_object_mut().unwrap(), "sessionId", to);
            } else if !per_record && index == 0 {
                match store.label {
                    "codex.sessions" => {
                        set(record["payload"].as_object_mut().unwrap(), "id", to);
                        set(record["payload"].as_object_mut().unwrap(), "session_id", to);
                    }
                    "copilot.session_events" => {
                        set(record["data"].as_object_mut().unwrap(), "sessionId", to);
                    }
                    _ => set(record.as_object_mut().unwrap(), "id", to),
                }
            }
        });
        return true;
    }
    let Some(Value::String(id)) = to else {
        return false;
    };
    let (table, _) = sqlite_names(store);
    let row = if store.label == "openclaw.sqlite" {
        3
    } else {
        2
    };
    let connection = Connection::open(&store.source.path).unwrap();
    if store.label == "opencode.sqlite" {
        connection
            .execute("insert into session_v2 values (?1, null, null)", [id])
            .unwrap();
    }
    let changed = connection
        .execute(
            &format!("update {table} set session_id = ?1 where seq = ?2"),
            rusqlite::params![id, row],
        )
        .unwrap();
    changed == 1
}

fn unusable_sessions() -> Vec<Value> {
    vec![
        json!(5),
        json!({"a":[1]}),
        json!("x".repeat(5_000)),
        json!("a\nb"),
        json!("a/b"),
        json!("a\\b"),
        json!("../x"),
        json!("a\u{1}b"),
        json!(format!("unusable-session-{}", "0".repeat(64))),
    ]
}

/// A session id that cannot be one costs that session its name: its records are
/// evaluated under a marker, apart from every other session.
#[test]
fn a_session_with_an_unusable_id_is_evaluated_apart_from_the_others() {
    let pipeline = bundled();
    for value in unusable_sessions() {
        for store in attacked() {
            let label = format!("{} {value:.40}", store.label);
            if !change_session(&store, &Some(value.clone())) {
                continue;
            }
            let scan = store.scan(&pipeline);
            assert!(scan.failure().is_none(), "{label}: {:?}", scan.failure());
            assert_eq!(scan.coverage(), Some(SourceCoverage::Partial), "{label}");
            assert_eq!(downloads(&scan), 3, "{label}");
            assert!(!scan.quarantined().is_empty(), "{label}");
            for unit in scan.quarantined() {
                assert_eq!(unit.code, "unusable_session_id", "{label}");
                let session = unit.session_id.as_deref().unwrap();
                assert!(session.starts_with("unusable-session-"), "{label}");
                assert_ne!(Some(session), value.as_str(), "{label}");
            }
            let sessions = detected_sessions(&label, &scan);
            if states_session_per_record(&store) {
                assert_eq!(scan.quarantined().len(), 1, "{label}");
                assert_eq!(sessions.len(), 2, "{label}: {sessions:?}");
                assert!(sessions.iter().any(|id| id == SESSION), "{label}");
            } else {
                assert_eq!(sessions.len(), 1, "{label}: {sessions:?}");
                assert_ne!(sessions, [SESSION], "{label}");
            }
        }
    }
}

/// A call that states no session is evaluated in one of its own, and given to
/// no other. A file whose one owner is missing fails as it did.
#[test]
fn a_call_that_states_no_session_is_evaluated_by_itself() {
    let pipeline = bundled();
    for value in [None, Some(Value::Null), Some(json!("")), Some(json!("  "))] {
        for store in attacked() {
            let label = format!("{} {value:?}", store.label);
            if !change_session(&store, &value) {
                continue;
            }
            let scan = store.scan(&pipeline);
            if states_session_per_record(&store) {
                assert_contained(&label, &scan, &["unusable_session_id"]);
                let session = scan.quarantined()[0].session_id.clone().unwrap();
                assert!(session.starts_with("unusable-session-"), "{label}");
                assert_eq!(downloads(&scan), 3, "{label}");
                let sessions = detected_sessions(&label, &scan);
                assert_eq!(sessions.len(), 2, "{label}");
                assert!(sessions.contains(&session), "{label}");
            } else {
                assert!(scan.failure().is_some(), "{label}");
            }
        }
    }
}

/// Two sessions of unusable ids stay two, and one stays one over its records.
#[test]
fn unusable_session_ids_neither_merge_nor_split_sessions() {
    let pipeline = bundled();
    for (first, second, sessions) in [("a/b", "a/c", 2), ("a/b", "a/b", 1), ("a/b", "\"a/b\"", 2)] {
        let store = attacked().remove(0);
        assert_eq!(store.label, "claude.projects");
        edit(&store, |index, record| {
            record["sessionId"] = json!(if index == 1 { first } else { second });
        });
        let scan = store.scan(&pipeline);
        assert_eq!(downloads(&scan), 3);
        assert_eq!(detected_sessions(first, &scan).len(), sessions, "{second}");
    }
}

/// The id of an entry, and the agent, model and provider, are left out.
#[test]
fn an_unusable_entry_id_or_model_costs_only_itself() {
    let pipeline = bundled();
    for value in ["", "a/b", "../x", "a\nb"] {
        for store in attacked() {
            let label = format!("{} {value:?}", store.label);
            if !matches!(store.label, "pi.sessions" | "openclaw.sqlite") {
                continue;
            }
            edit(&store, |index, record| {
                if index == 3 {
                    record["id"] = json!(value);
                }
            });
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &["unusable_record_id"]);
            assert_eq!(downloads(&scan), 3, "{label}");
        }
    }
    for value in [
        json!(5),
        json!({"a":1}),
        json!("x".repeat(5_000)),
        json!("a\nb"),
    ] {
        for store in attacked() {
            let label = format!("{} model {value:.40}", store.label);
            let mut last = 0;
            edit(&store, |index, _| last = index);
            edit(&store, |index, record| match store.label {
                "copilot.session_events" if index == 0 => {
                    record["data"]["selectedModel"] = value.clone();
                }
                "opencode.sqlite" if index == last => record["model"]["id"] = value.clone(),
                "pi.sessions" | "openclaw.sqlite" if index == last => {
                    record["message"]["model"] = value.clone();
                }
                "codex.sessions" if index == last => record["payload"]["model"] = value.clone(),
                "claude.projects" | "openclaw.agents" | "qwen.projects" if index == last => {
                    record["model"] = value.clone();
                }
                _ => {}
            });
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &["unusable_session_metadata"]);
            assert_eq!(downloads(&scan), 3, "{label}");
            assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
        }
    }
}

/// When no record of a source can be read its format is unknown, and it fails.
#[test]
fn a_source_of_which_nothing_can_be_read_still_fails() {
    let pipeline = bundled();
    let store = attacked().remove(0);
    edit(&store, |_, record| {
        record.as_object_mut().unwrap().remove("sessionId");
    });
    let scan = store.scan(&pipeline);
    let failure = scan.failure().expect("no record states a session");
    assert_eq!(
        failure.acquisition_error().unwrap().code(),
        "replay_unverifiable"
    );
}

/// A Codex record of an older shape holds its command itself, not in
/// arguments. A long one is read whole, as in every other call.
#[test]
fn a_long_command_of_an_older_codex_record_is_read_whole() {
    let pipeline = bundled();
    let store = attacked()
        .into_iter()
        .find(|store| store.label == "codex.sessions")
        .unwrap();
    let transcript = fs::read_to_string(&store.source.path).unwrap();
    for kind in ["tool_call", "function_call"] {
        for command in [
            DOWNLOAD.to_owned(),
            format!("{}{DOWNLOAD}", "echo synthetic step, done\n".repeat(400)),
            format!("echo {}; {DOWNLOAD}", "w".repeat(5_000)),
            format!("{}{DOWNLOAD}", "echo synthetic step, done\n".repeat(2_300)),
        ] {
            let label = format!("{kind} {}", command.len());
            let record = json!({"type":kind,"timestamp":"2026-11-20T10:00:09.000Z","name":"shell","call_id":"call-9","command":command});
            fs::write(&store.source.path, format!("{transcript}{record}\n")).unwrap();
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &[]);
            assert_eq!(downloads(&scan), 4, "{label}");
        }
    }
}

/// The session id an event reports finds that session's transcript, and only
/// that one, in every store that can hold such an id.
#[test]
fn a_session_with_an_unusable_id_is_found_by_the_id_events_report() {
    let pipeline = bundled();
    for value in ["a/b", "../x", "a\nb"] {
        for store in attacked() {
            let label = format!("{} {value:?}", store.label);
            assert!(change_session(&store, &Some(json!(value))), "{label}");
            let scan = store.scan(&pipeline);
            let marker = scan.quarantined()[0].session_id.clone().unwrap();
            let mut options = SessionRecordOptions::full_transcript();
            options.session_id = Some(marker);
            let page = read_session_records(&store.source, &options)
                .unwrap_or_else(|error| panic!("{label}: {error:?}"));
            let calls = if states_session_per_record(&store) {
                1
            } else {
                3
            };
            assert_eq!(call_texts(&page).len(), calls, "{label}");
        }
    }
}

/// Any text without a separator or control character is a session id. It is
/// reported as stated, by findings of one call and of the session, however
/// long it is and whatever it holds.
#[test]
fn a_session_id_with_spaces_or_of_any_length_is_usable() {
    let pipeline = bundled();
    let long = "x".repeat(4_096);
    for value in ["a b", " a", "a\u{2028}b", "<session a>", &long[..97], &long] {
        for store in attacked() {
            let label = format!("{} {value:.40?}", store.label);
            assert!(change_session(&store, &Some(json!(value))), "{label}");
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &[]);
            assert_eq!(downloads(&scan), 3, "{label}");
            let sessions = detected_sessions(&label, &scan);
            let expected = if states_session_per_record(&store) {
                2
            } else {
                1
            };
            assert_eq!(sessions.len(), expected, "{label}: {sessions:?}");
        }
    }
}

/// A message may lack the field for a session: the source is whole. A call that
/// lacks it, and a record whose field is empty, is evaluated in a session of its
/// own and listed.
#[test]
fn a_message_without_a_session_field_is_no_damage() {
    let pipeline = bundled();
    for store in attacked() {
        let shell = match store.label {
            "openclaw.agents" => "exec",
            "qwen.projects" => "run_shell_command",
            _ => continue,
        };
        let transcript = fs::read_to_string(&store.source.path).unwrap();
        let write = |stated: Value, content: Value| {
            let mut record = json!({"type":"assistant","id":"message-9","timestamp":"2026-11-20T10:00:00.000Z","content":content});
            let stated = stated.as_object().unwrap().clone();
            record.as_object_mut().unwrap().extend(stated);
            fs::write(&store.source.path, format!("{record}\n{transcript}")).unwrap();
        };
        for empty in [Value::Null, json!(""), json!(" ")] {
            write(json!({"sessionId":empty}), json!("synthetic words"));
            let scan = store.scan(&pipeline);
            assert_contained(store.label, &scan, &["unusable_session_id"]);
        }
        write(json!({}), json!("synthetic words"));
        let scan = store.scan(&pipeline);
        assert_contained(store.label, &scan, &[]);
        assert_eq!(downloads(&scan), 3);
        assert!(
            store
                .records()
                .records()
                .iter()
                .any(|record| record.text() == "synthetic words")
        );

        write(
            json!({}),
            json!([{"type":"tool_use","id":"call-9","name":shell,"input":{"command":DOWNLOAD}}]),
        );
        let scan = store.scan(&pipeline);
        assert_contained(store.label, &scan, &["unusable_session_id"]);
        assert_eq!(scan.quarantined()[0].native_id, "message-9");
        assert_eq!(downloads(&scan), 4);
        let sessions = detected_sessions(store.label, &scan);
        assert_eq!(sessions.len(), 2);
        let own = scan.quarantined()[0].session_id.as_deref();
        // A longer file does not change what it is called.
        let transcript = fs::read_to_string(&store.source.path).unwrap();
        let again = format!("{transcript}{}\n", transcript.lines().nth(1).unwrap());
        fs::write(&store.source.path, again).unwrap();
        let grown = store.scan(&pipeline);
        assert_eq!(grown.quarantined()[0].session_id.as_deref(), own);
        // The transcript still holds the record: links count it.
        let page = store.records();
        for action in &scan.action_findings {
            let link = action.session_record_link().expect("a link");
            let record = page
                .records()
                .iter()
                .find(|record| record.ordinal() == link.ordinal())
                .expect("the linked record");
            assert_eq!(Some(record.record_key()), link.record_key());
            assert_eq!(record.session_id(), action.session_id());
        }
    }
}
