//! The bound that tells, without projecting a source, that all of it fits.

use super::*;
use crate::acquisition::{RecordReader, RetainedBound};
use crate::sources::{claude, codex, envelope, openclaw, pi, qwen};
use std::collections::BTreeMap;

fn bound_of(reader: &impl RecordReader, lines: &[Value]) -> usize {
    let mut bound = RetainedBound::default();
    for value in lines {
        bound.add(value, reader.outside(value));
    }
    bound.bytes()
}

fn retained_bound(source: &Source, lines: &[Value]) -> usize {
    let envelope = |adapter| {
        let reader = envelope::native::EnvelopeReader::new(adapter);
        bound_of(&reader, lines)
    };
    match source.client {
        ClientId::Claude => {
            let reader = claude::native::ClaudeReader::new(source, SourceAccess::ByName, false);
            bound_of(&reader, lines)
        }
        ClientId::Codex => bound_of(&codex::native::CodexReader::new(source), lines),
        ClientId::Pi => bound_of(&pi::native::PiReader::new(), lines),
        ClientId::Qwen => envelope(&qwen::native::ADAPTER),
        ClientId::OpenClaw => envelope(&openclaw::native::ADAPTER),
        client => panic!("{client:?} is not read record by record"),
    }
}

/// The records of every upstream format case that is read record by record,
/// and of the generic tool calls, with the client and source ID of each source.
/// `None` in the published crate, which holds no format cases.
fn format_sources() -> Option<Vec<(ClientId, String, Vec<Value>)>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // In the repository a missing case fails the test.
    if !root.join("crates/telltale-sources/Cargo.toml").is_file() {
        return None;
    }
    let lines_of = |input: &Value| match &input["fixture"] {
        Value::String(fixture) if fixture.ends_with(".jsonl") => {
            let text = std::fs::read_to_string(root.join(fixture)).unwrap();
            let lines = text.lines().map(serde_json::from_str);
            Some(lines.collect::<Result<Vec<Value>, _>>().unwrap())
        }
        _ => input["jsonl"].as_array().cloned(),
    };
    let mut sources = Vec::new();
    for (client, name, source_id) in [
        (ClientId::Claude, "claude", "claude.projects"),
        (ClientId::Codex, "codex", "codex.sessions"),
        (ClientId::Pi, "pi", "pi.sessions"),
        (ClientId::Qwen, "qwen", "qwen.projects"),
        (ClientId::OpenClaw, "openclaw", "openclaw.agents"),
    ] {
        for case in std::fs::read_dir(root.join("tests/upstream_formats/cases").join(name)).unwrap()
        {
            let case = std::fs::read(case.unwrap().path()).unwrap();
            let case: Value = serde_json::from_slice(&case).unwrap();
            let files = case["discover"]["files"].as_object();
            let inputs = files.into_iter().flat_map(|files| files.values());
            sources.extend(
                inputs
                    .chain([&case["acquire"]])
                    .filter_map(lines_of)
                    .map(|lines| (client, source_id.to_owned(), lines)),
            );
        }
    }
    for (name, arguments) in [
        ("Bash", json!({"command": "synthetic", "timeout": 1.5})),
        (
            "Write",
            json!({"file_path": "/tmp/synthetic", "content": "synthetic"}),
        ),
        (
            "WebFetch",
            json!({"url": "https://example.test/", "prompt": "synthetic"}),
        ),
        (
            "Task",
            json!({"prompt": "synthetic", "description": "synthetic"}),
        ),
        (
            "apply_patch",
            json!({"input": "*** Begin Patch\n*** End Patch"}),
        ),
        (
            "mcp__srv__run",
            json!({"command": "synthetic", "path": "/tmp/synthetic",
            "url": "https://example.test/", "list": ["a", 1.5], "nested": {"b": null}}),
        ),
    ] {
        let generic = tool_call_corpus(name, &arguments, &json!([{"type":"text","text":"done"}]));
        sources.extend(generic.into_iter().map(|(client, source_id, _, text)| {
            let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
            (client, source_id.to_owned(), lines.collect())
        }));
    }
    Some(sources)
}

/// The pointers of every value in `value`.
fn pointers(value: &Value, at: &str, found: &mut Vec<String>) {
    found.push(at.to_owned());
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                pointers(item, &format!("{at}/{index}"), found);
            }
        }
        Value::Object(members) => {
            for (key, item) in members {
                let key = key.replace('~', "~0").replace('/', "~1");
                pointers(item, &format!("{at}/{key}"), found);
            }
        }
        _ => {}
    }
}

/// What a value can be made into to hold much more: text that grows as JSON or
/// when normalized, JSON that grows when it is read, many items and members.
fn grown(value: &Value) -> Vec<Value> {
    let many = |item: &str| format!("[{}]", vec![item; 300].join(","));
    match value {
        Value::String(text) => {
            let members = (0..150).map(|index| format!("\"m{index}\":0e0"));
            let members = members.collect::<Vec<_>>().join(",");
            vec![
                json!("x".repeat(1_500)),
                json!("\"\\\n".repeat(500)),
                json!("'".repeat(1_500)),
                json!("\"".repeat(1_500)),
                json!("\\".repeat(1_500)),
                json!("\u{1}".repeat(500)),
                json!("\u{fb2c}".repeat(500)),
                json!(format!("{text}{}", " a/b".repeat(300))),
                json!(many("0e0")),
                json!(many("\"\\u0001\"")),
                json!(many("{\"type\":\"text\",\"text\":\"a\"}")),
                json!(format!(
                    "{{\"command\":\"{}\",{members}}}",
                    "y".repeat(1_500)
                )),
            ]
        }
        Value::Array(items) if !items.is_empty() => {
            let quotes = ["'", "\"", "\\"].map(|quote| json!([quote.repeat(1_500)]));
            let many = json!(items.iter().cycle().take(50).collect::<Vec<_>>());
            quotes.into_iter().chain([many]).collect()
        }
        Value::Object(members) => {
            let mut members = members.clone();
            members.extend((0..50).map(|index| (format!("extra{index}"), json!(["é", 0.5]))));
            vec![Value::Object(members)]
        }
        _ => Vec::new(),
    }
}

/// A source over its budget is read with less of its calls' values, and only
/// this bound tells which source may be. So no format may retain more than it,
/// whatever its records hold.
#[test]
fn no_format_retains_more_than_the_bound() {
    let Some(sources) = format_sources() else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let mut worst = BTreeMap::<ClientId, (f64, String)>::new();
    let mut read = BTreeMap::<ClientId, usize>::new();
    for (client, source_id, lines) in sources {
        let source = Source {
            client,
            source_id,
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        let mut check = |lines: &[Value], grown: &str| {
            let text = lines.iter().map(|line| format!("{line}\n"));
            std::fs::write(&source.path, text.collect::<String>()).unwrap();
            // Another type or ID can make a source invalid.
            let Ok(batch) = acquire_source(&source, options()) else {
                return;
            };
            *read.entry(client).or_default() += 1;
            let retained = retained_bytes(&batch.observations);
            let share = retained as f64 / retained_bound(&source, lines) as f64;
            let worst = worst.entry(client).or_default();
            if share > worst.0 {
                *worst = (share, grown.to_owned());
            }
        };
        check(&lines, "");
        for (index, line) in lines.iter().enumerate() {
            let mut found = Vec::new();
            pointers(line, "", &mut found);
            for pointer in &found {
                for value in grown(line.pointer(pointer).unwrap()) {
                    let mut lines = lines.clone();
                    let shown = value.to_string().chars().take(40).collect::<String>();
                    *lines[index].pointer_mut(pointer).unwrap() = value;
                    check(&lines, &format!("{pointer} {shown}"));
                }
            }
            // What one record says can be held for each that follows.
            found.retain(|pointer| line.pointer(pointer).unwrap().is_string());
            for pointer in found {
                let mut lines = lines.clone();
                *lines[index].pointer_mut(&pointer).unwrap() = json!("i".repeat(4_000));
                let rest = lines[index + 1..].iter().cycle().take(20).cloned();
                lines = lines[..=index].iter().cloned().chain(rest).collect();
                check(&lines, &format!("{pointer} before others"));
            }
        }
    }
    assert_eq!(read.len(), 5);
    assert!(read.values().all(|read| *read > 100), "{read:?}");
    for (client, (share, grown)) in worst {
        assert!(
            share <= 1.0,
            "{client:?} retains {share} of its bound: {grown}"
        );
    }
}

/// A Claude result of `text` that is spilled to a file beside the transcript.
fn spilled(directory: &std::path::Path, text: &str) -> (Source, Value) {
    let spills = directory.join("synthetic/tool-results");
    std::fs::create_dir_all(&spills).unwrap();
    std::fs::write(spills.join("b1.txt"), text).unwrap();
    let notice = "<persisted-output>\nOutput too large (3KB). Full output saved to: \
        /p/synthetic/tool-results/b1.txt\n\nPreview (first 2KB):\na\n...\n</persisted-output>";
    let result = json!({"type":"user","sessionId":"synthetic","message":{"role":"user",
        "content":[{"type":"tool_result","tool_use_id":"c","content":notice}]}});
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".to_owned(),
        kind: SourceKind::Jsonl,
        path: directory.join("synthetic.jsonl"),
    };
    (source, result)
}

/// A Claude transcript only names the files that hold its longest results.
#[test]
fn a_spilled_result_retains_no_more_than_the_bound() {
    let directory = tempfile::tempdir().unwrap();
    let bytes = telltale_schema::observation::TOOL_RESULT_MAX_TEXT_BYTES;
    for text in ["x", "\"\\\n", "\u{1}", "\u{fb2c}", "{\"a\":[0e0]}"] {
        for bytes in [bytes / 8, bytes - 200, bytes] {
            let (source, result) = spilled(directory.path(), &text.repeat(bytes / text.len()));
            std::fs::write(&source.path, format!("{result}\n")).unwrap();
            let bound = retained_bound(&source, &[result]);
            let batch = acquire_source(&source, options()).unwrap();
            let retained = retained_bytes(&batch.observations);
            let read = retained > bytes / 2 || !batch.bounded.is_empty();
            assert!(read, "{text:?}: the file is read");
            assert!(retained <= bound, "{text:?}: {retained} of {bound}");
        }
    }
}

/// Every record stays, and the calls with the longest values keep less of them.
#[test]
fn a_source_over_its_budget_loses_values_and_no_record() {
    let directory = tempfile::tempdir().unwrap();
    let (source, result) = spilled(directory.path(), &"x".repeat(60_000));
    let call = |name: &str, input: Value| {
        json!({"type":"assistant","sessionId":"synthetic","message":{"role":"assistant",
            "content":[{"type":"tool_use","id":"c","name":name,"input":input}]}})
    };
    let mut lines = vec![call("Bash", json!({"command": "ls"}))];
    lines.extend(vec![result; 130]);
    let long = json!({"command": "ls", "text": "y".repeat(30_000)});
    lines.extend(vec![call("mcp__srv__run", long); 20]);
    let write = |lines: &[Value]| {
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        acquire_source(&source, options()).unwrap()
    };

    // Most of the results leave room for every value.
    let batch = write(&lines[31..]);
    assert_eq!((batch.quarantined.len(), batch.bounded.len()), (0, 0));

    let batch = write(&lines);
    assert!(batch.quarantined.is_empty());
    let records = batch
        .observations
        .iter()
        .map(|observation| observation.source().source_sequence());
    let records = records.collect::<std::collections::BTreeSet<_>>();
    assert_eq!(records.len(), lines.len());
    let shorter = bounded_units(&batch);
    assert!(!shorter.is_empty());
    assert!(shorter.iter().all(|(_, sequence, target, _)| {
        *sequence > 130 && *target == BoundedTarget::Arguments
    }));
    let results = batch.observations.iter().filter(|observation| {
        observation.stage() == telltale_schema::observation::ObservationStage::ToolResultReturned
    });
    let results = results.map(CanonicalObservationV2::retained_byte_len);
    assert_eq!(results.clone().count(), 130);
    assert!(results.min().unwrap() > 60_000);
    assert!(retained_bytes(&batch.observations) <= MAX_CANONICAL_RETAINED_BYTES);
}

/// OpenClaw's store holds the same entries as rows.
#[cfg(feature = "opencode-sqlite")]
#[test]
fn an_openclaw_store_retains_no_more_than_the_bound() {
    use crate::sources::openclaw::sqlite::{extract_openclaw_sqlite_records, fixture};

    let Some(sources) = format_sources() else {
        return;
    };
    let entries = sources
        .iter()
        .filter(|(client, ..)| *client == ClientId::Pi);
    let mut read = 0;
    for entry in entries.flat_map(|(_, _, lines)| lines.iter().skip(1)) {
        let mut found = Vec::new();
        pointers(entry, "", &mut found);
        let mut rows = Vec::new();
        for pointer in found {
            for value in grown(entry.pointer(&pointer).unwrap()) {
                let mut entry = entry.clone();
                *entry.pointer_mut(&pointer).unwrap() = value;
                rows.push(("synthetic", rows.len() as i64, entry));
            }
        }
        // One row at a time, since they do not need the same share of it.
        for row in rows {
            let (_directory, source) = fixture(&[row]);
            let Ok(batch) = acquire_source(&source, options()) else {
                continue;
            };
            read += usize::from(!batch.observations.is_empty());
            let store = extract_openclaw_sqlite_records(&source, false, None);
            let bound = store.unwrap_or_else(|_| panic!("a store")).retained_bound;
            assert!(retained_bytes(&batch.observations) <= bound);
        }
    }
    assert!(read > 50, "{read}");
}
