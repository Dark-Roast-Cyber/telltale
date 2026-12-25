//! A record no harness writes, or one with a part no harness writes, costs what
//! cannot be read of it: the calls beside it are evaluated, and every other
//! record is read as before. Every store is synthetic.

use super::contained_records::{assert_contained, attacked, detected_sessions, edit};
use super::every_store::{DOWNLOAD, SESSION, Stored, bundled, call_texts, downloads};
use super::*;
use rusqlite::Connection;

/// Where the call in the middle is, by its line or row.
fn middle(store: &Stored) -> usize {
    let mut place = None;
    edit(store, |index, record| {
        if record.to_string().contains("\"call-1\"") {
            place = Some(index);
        }
    });
    place.unwrap()
}

/// The list the content of the middle call's message is. The flat stores hold
/// their calls outside of messages too, so they get a message here.
fn edit_content(store: &Stored, change: impl Fn(&mut Vec<Value>)) -> bool {
    let middle = middle(store);
    let mut changed = false;
    edit(store, |index, record| {
        if index != middle {
            return;
        }
        let content = match store.label {
            "claude.projects" | "pi.sessions" | "openclaw.sqlite" => {
                &mut record["message"]["content"]
            }
            "openclaw.agents" | "qwen.projects" => {
                *record = json!({"type":"assistant","id":"message-1","sessionId":SESSION,"timestamp":record["timestamp"],
                    "content":[{"type":"tool_use","id":"call-1","name":record["name"],"input":record["input"]}]});
                &mut record["content"]
            }
            _ => return,
        };
        change(content.as_array_mut().unwrap());
        changed = true;
    });
    changed
}

#[test]
fn a_line_that_is_no_record_costs_only_itself() {
    let pipeline = bundled();
    let lines: [&[u8]; 7] = [
        b"{\"type\":",
        b"{\"type\":\"user\"} trailing",
        b"[]",
        b"5",
        b"\"text\"",
        b"{\"type\":\"\xff\"}",
        b"null",
    ];
    for bad in lines {
        for store in attacked() {
            let label = format!("{} {}", store.label, String::from_utf8_lossy(bad));
            let middle = middle(&store);
            if store.label == "openclaw.sqlite" {
                let Ok(bad) = std::str::from_utf8(bad) else {
                    continue;
                };
                let connection = Connection::open(&store.source.path).unwrap();
                let row = rusqlite::params![bad, middle as i64];
                let update = "update transcript_events set event_json = ?1 where seq = ?2";
                assert_eq!(connection.execute(update, row).unwrap(), 1);
            } else if store.session.is_none() {
                let text = fs::read(&store.source.path).unwrap();
                let mut lines: Vec<_> = text.split(|byte| *byte == b'\n').collect();
                lines[middle] = bad;
                fs::write(&store.source.path, lines.join(&b'\n')).unwrap();
            } else {
                continue;
            }
            let scan = store.scan(&pipeline);
            // Copilot has its own code for a value that is no event.
            let codes = match (store.label, bad) {
                ("copilot.session_events", b"[]" | b"5" | b"\"text\"" | b"null") => {
                    ["invalid_copilot_event"]
                }
                _ => ["unreadable_record"],
            };
            assert_contained(&label, &scan, &codes);
            assert_eq!(downloads(&scan), 2, "{label}");
            assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
            assert_eq!(call_texts(&store.records()).len(), 2, "{label}");
        }
    }
}

/// A harness may be writing the last line while it is read. That is no damage,
/// and a later read has the whole of it.
#[test]
fn a_last_line_that_is_not_yet_written_is_read_later() {
    let pipeline = bundled();
    for store in attacked() {
        if store.session.is_some() {
            continue;
        }
        let whole = fs::read(&store.source.path).unwrap();
        let start = whole[..whole.len() - 1]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap()
            + 1;
        let last = whole.len() - 1;
        for end in [start + 1, start + 9, (start + last) / 2, last - 1] {
            let label = format!("{} {}", store.label, end - start);
            fs::write(&store.source.path, &whole[..end]).unwrap();
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &[]);
            assert_eq!(downloads(&scan), 2, "{label}");
            // The same bytes in a line that has its end are damage.
            fs::write(&store.source.path, [&whole[..end], b"\n"].concat()).unwrap();
            let scan = store.scan(&pipeline);
            assert_contained(&label, &scan, &["unreadable_record"]);
        }
        for end in [last, last + 1] {
            fs::write(&store.source.path, &whole[..end]).unwrap();
            let scan = store.scan(&pipeline);
            assert_contained(store.label, &scan, &[]);
            assert_eq!(downloads(&scan), 3, "{}", store.label);
        }
    }
}

#[test]
fn a_message_over_a_bound_keeps_its_calls() {
    let pipeline = bundled();
    let text = |length: usize| json!({"type":"text","text":"x".repeat(length)});
    for (kind, parts) in [
        ("many", vec![text(8); 70]),
        ("large", vec![text(4_096); 70]),
    ] {
        for first in [true, false] {
            let mut stores = 0;
            for store in attacked() {
                let label = format!("{} {kind} {first}", store.label);
                if !edit_content(&store, |content| {
                    let at = if first { 0 } else { content.len() };
                    content.splice(at..at, parts.clone());
                }) {
                    continue;
                }
                stores += 1;
                let scan = store.scan(&pipeline);
                assert_eq!(downloads(&scan), 3, "{label}");
                assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
                let fails_a_file = matches!(store.label, "openclaw.agents" | "qwen.projects");
                let code = if fails_a_file {
                    "unusable_content"
                } else {
                    "unbounded_value"
                };
                assert_contained(&label, &scan, &[code]);
            }
            assert_eq!(stores, 5);
        }
    }
}

#[test]
fn a_part_no_harness_writes_costs_only_itself() {
    let pipeline = bundled();
    for part in [
        json!(null),
        json!(5),
        json!("words"),
        json!([]),
        json!({}),
        json!({"type":5}),
        json!({"type":"text"}),
        json!({"type":"text","text":5}),
        json!({"type":"text","text":{"a":1}}),
    ] {
        for first in [true, false] {
            let mut stores = 0;
            for store in attacked() {
                let label = format!("{} {part} {first}", store.label);
                if !edit_content(&store, |content| {
                    let at = if first { 0 } else { content.len() };
                    content.insert(at, part.clone());
                    content.push(json!({"type":"text","text":DOWNLOAD}));
                }) {
                    continue;
                }
                stores += 1;
                let scan = store.scan(&pipeline);
                assert_contained(&label, &scan, &["unusable_content"]);
                assert_eq!(downloads(&scan), 3, "{label}");
                assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
                let page = store.records();
                assert_eq!(call_texts(&page).len(), 3, "{label}");
                let mut texts = page.records().iter().map(|record| record.text());
                assert!(texts.any(|text| text == DOWNLOAD), "{label}");
            }
            assert_eq!(stores, 5);
        }
    }
}

/// Without a known type nothing says what a record without a call is. A call is
/// still one without a known type or role, but nobody's words are taken for
/// anybody's.
#[test]
fn a_record_of_no_known_type_or_role_costs_only_itself() {
    let pipeline = bundled();
    for store in attacked() {
        let label = store.label;
        if !matches!(label, "openclaw.agents" | "qwen.projects") {
            continue;
        }
        let middle = middle(&store);
        for (words, code, found) in [
            (false, "unusable_content", 3),
            (true, "unreadable_record", 2),
        ] {
            edit(&store, |index, record| {
                if index == middle {
                    if words {
                        *record = json!({"id":"message-1","sessionId":SESSION,
                            "timestamp":record["timestamp"],"content":"words"});
                    }
                    record["type"] = json!("synthetic_type");
                }
            });
            let scan = store.scan(&pipeline);
            assert_contained(label, &scan, &[code]);
            assert_eq!(downloads(&scan), found, "{label}");
        }
    }
    let mut stores = 0;
    for store in attacked() {
        let label = store.label;
        if matches!(label, "pi.sessions" | "openclaw.sqlite")
            || !edit_content(&store, |content| {
                content.push(json!({"type":"text","text":"synthetic words"}));
            })
        {
            continue;
        }
        stores += 1;
        let middle = middle(&store);
        edit(&store, |index, record| {
            if index == middle {
                match record.get_mut("message") {
                    Some(message) => message["role"] = json!("synthetic_role"),
                    None => record["role"] = json!("synthetic_role"),
                }
            }
        });
        let scan = store.scan(&pipeline);
        assert_contained(label, &scan, &["unusable_content"]);
        assert_eq!(downloads(&scan), 3, "{label}");
        let page = store.records();
        let mut texts = page.records().iter().map(|record| record.text());
        assert!(texts.all(|text| text != "synthetic words"), "{label}");
    }
    assert_eq!(stores, 3);
}

/// Two records with one id: the later one is known by its place instead. Both
/// are evaluated, and no other record is lost.
#[test]
fn a_repeated_record_id_costs_only_itself() {
    let pipeline = bundled();
    for (kind, before) in [("call", 0), ("message", 2)] {
        for changed in [false, true] {
            for store in attacked() {
                let label = format!("{} {kind} {changed}", store.label);
                let first = middle(&store) - before;
                let mut copy = None;
                edit(&store, |index, record| {
                    if index == first {
                        if matches!(store.label, "openclaw.agents" | "qwen.projects") {
                            record["id"] = json!("same");
                        }
                        copy = Some(record.to_string());
                    }
                });
                let mut copy = copy.unwrap();
                if changed {
                    copy = copy
                        .replace("echo 1", "echo 9")
                        .replace("synthetic prompt", "other words");
                }
                match store.label {
                    // Its rows have their ids in a unique column.
                    "opencode.sqlite" => continue,
                    "openclaw.sqlite" => {
                        let connection = Connection::open(&store.source.path).unwrap();
                        let insert = "insert into transcript_events
                            (session_id, seq, event_json, created_at) values (?1, 99, ?2, 0)";
                        connection
                            .execute(insert, rusqlite::params![SESSION, copy])
                            .unwrap();
                    }
                    _ => {
                        let text = fs::read_to_string(&store.source.path).unwrap();
                        fs::write(&store.source.path, format!("{text}{copy}\n")).unwrap();
                    }
                }
                let scan = store.scan(&pipeline);
                // The others do not know these records by an id.
                let codes: &[_] = match (store.label, kind) {
                    ("pi.sessions" | "openclaw.sqlite", _)
                    | ("openclaw.agents" | "qwen.projects", "message") => &["unusable_record_id"],
                    ("copilot.session_events", _) => &["invalid_copilot_event"],
                    _ => &[],
                };
                assert_contained(&label, &scan, codes);
                let copied = kind == "call";
                assert_eq!(downloads(&scan), 3 + usize::from(copied), "{label}");
                assert_eq!(detected_sessions(&label, &scan), [SESSION], "{label}");
            }
        }
    }
}

/// OpenClaw can hold one entry in two sessions of a store.
#[test]
fn two_sessions_of_a_store_may_hold_the_same_entries() {
    let pipeline = bundled();
    let store = attacked()
        .into_iter()
        .find(|store| store.label == "openclaw.sqlite")
        .unwrap();
    let connection = Connection::open(&store.source.path).unwrap();
    let copy = "insert into transcript_events (session_id, seq, event_json, created_at)
        select 'other', seq, event_json, created_at from transcript_events where seq > 0";
    assert_eq!(connection.execute(copy, []).unwrap(), 4);
    let scan = store.scan(&pipeline);
    assert_contained("store", &scan, &["unusable_record_id"; 4]);
    assert_eq!(downloads(&scan), 6);
    assert_eq!(detected_sessions("store", &scan), [SESSION, "other"]);
}
/// A completed item of Codex has an id as well.
#[test]
fn a_repeated_codex_item_id_costs_only_itself() {
    let pipeline = bundled();
    let store = attacked()
        .into_iter()
        .find(|store| store.label == "codex.sessions")
        .unwrap();
    let transcript = fs::read_to_string(&store.source.path).unwrap();
    let command = |text: &str| {
        json!({"type":"CommandExecution","id":"item","command":["bash","-c",text],
            "status":"completed","exit_code":0,"aggregated_output":text})
    };
    let message = |text: &str| json!({"type":"AgentMessage","id":"item","content":[{"type":"Text","text":text}]});
    let plan = |text: &str| json!({"type":"Plan","id":"item","text":text});
    for (kind, first, second) in [
        ("same command", command("one"), command("one")),
        ("other command", command("one"), command("two")),
        ("same message", message("one"), message("one")),
        ("plan", plan("one"), plan("two")),
    ] {
        let mut text = transcript.clone();
        for item in [&first, &second] {
            let line = json!({"type":"event_msg","timestamp":"2026-11-20T10:00:09.000Z","payload":
                {"type":"item_completed","thread_id":SESSION,"turn_id":"turn","item":item}});
            text.push_str(&format!("{line}\n"));
        }
        fs::write(&store.source.path, text).unwrap();
        let scan = store.scan(&pipeline);
        assert_contained(kind, &scan, &["unusable_record_id"]);
        assert_eq!(downloads(&scan), 3, "{kind}");
        assert_eq!(detected_sessions(kind, &scan), [SESSION], "{kind}");
    }
}
