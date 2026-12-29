//! The text of a tool result that is a list of content blocks, through the
//! public pipeline, for every source that keeps such a list. A result of text
//! blocks beside an image is read for its text as an all-text result is.
//! Every store is synthetic and owned by the test.

use std::path::{Path, PathBuf};

#[cfg(feature = "opencode-sqlite")]
use rusqlite::Connection;
use serde_json::{Value, json};
use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, Source, SourceKind, SourceScan,
};

/// Matches the bundled `credential.api_key.pattern` rule; not a credential.
const TOKEN: &str = "sk-synthetic-result-token-000000";

const RULES: &str = r#"title: synthetic
id: 5a5b6c1e-6f0e-4d0f-9a55-0c7f3f1f7d21
name: synthetic.result
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.result|re: 'result-needle'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 3
    explanation: 'synthetic'
    tags: [synthetic]
"#;

fn text_block(value: &str) -> Value {
    json!({"type": "text", "text": value})
}

fn image() -> Value {
    json!({"type": "image", "data": "cmVzdWx0LW5lZWRsZQ==", "mimeType": "image/png"})
}

fn jsonl(directory: &Path, client: ClientId, source_id: &str, lines: &[Value]) -> Source {
    let path = directory.join("synthetic.jsonl");
    let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
    std::fs::write(&path, body).unwrap();
    source(client, source_id, SourceKind::Jsonl, path)
}

fn source(client: ClientId, source_id: &str, kind: SourceKind, path: PathBuf) -> Source {
    Source {
        client,
        source_id: source_id.into(),
        kind,
        path,
    }
}

const SESSION: &str = "0b5d6c1e-0000-7000-8000-000000000001";
const TIME: &str = "2026-11-29T10:00:01.000Z";

fn codex(record: Value) -> Vec<Value> {
    vec![
        json!({"timestamp": TIME, "type": "session_meta", "payload": {"id": SESSION, "timestamp": TIME, "cwd": "/synthetic", "originator": "synthetic", "cli_version": "0.174.0", "source": "cli", "history_mode": "paginated"}}),
        json!({"timestamp": TIME, "type": record["type"], "payload": record["payload"]}),
    ]
}

fn pi_entries(content: &Value) -> Vec<Value> {
    vec![
        json!({"type": "session", "version": 3, "id": SESSION, "timestamp": TIME, "cwd": "/synthetic"}),
        json!({"type": "message", "id": "e1", "parentId": null, "timestamp": TIME, "message": {
            "role": "toolResult", "toolCallId": "call-1", "toolName": "synthetic_tool",
            "content": content, "isError": false, "timestamp": 1}}),
    ]
}

/// One tool result with `content`, in each source's own format.
fn sources(directory: &Path, content: &Value) -> Vec<(&'static str, Source)> {
    let at = |name: &str| {
        let path = directory.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    };
    let block = json!([{"type": "tool_result", "tool_use_id": "call-1", "tool_call_id": "call-1",
        "content": content}]);
    let user = json!({"type": "user", "uuid": "u1", "sessionId": SESSION, "timestamp": TIME,
        "message": {"role": "user", "content": block}});
    let envelope = json!({"type": "user", "sessionId": SESSION, "timestamp": TIME,
        "content": block});
    let codex_output = codex(json!({"type": "response_item", "payload": {
        "type": "function_call_output", "call_id": "call-1", "output": content}}));
    let codex_item = codex(json!({"type": "event_msg", "payload": {
        "type": "item_completed", "thread_id": SESSION, "turn_id": "turn-1", "item": {
            "type": "McpToolCall", "id": "call-1", "server": "synthetic", "tool": "synthetic_tool",
            "arguments": {}, "status": "completed",
            "result": {"content": content, "structuredContent": null, "isError": false},
            "error": null}}}));

    #[cfg_attr(not(feature = "opencode-sqlite"), allow(unused_mut))]
    let mut all = vec![
        (
            "claude",
            jsonl(&at("claude"), ClientId::Claude, "claude.projects", &[user]),
        ),
        (
            "codex output",
            jsonl(
                &at("output"),
                ClientId::Codex,
                "codex.sessions",
                &codex_output,
            ),
        ),
        (
            "codex MCP item",
            jsonl(&at("item"), ClientId::Codex, "codex.sessions", &codex_item),
        ),
        (
            "openclaw transcript",
            jsonl(
                &at("openclaw"),
                ClientId::OpenClaw,
                "openclaw.agents",
                std::slice::from_ref(&envelope),
            ),
        ),
        (
            "pi",
            jsonl(&at("pi"), ClientId::Pi, "pi.sessions", &pi_entries(content)),
        ),
        (
            "qwen",
            jsonl(&at("qwen"), ClientId::Qwen, "qwen.projects", &[envelope]),
        ),
    ];
    #[cfg(feature = "opencode-sqlite")]
    all.extend(stores(&at("stores"), content));
    all
}

#[cfg(feature = "opencode-sqlite")]
fn stores(directory: &Path, content: &Value) -> [(&'static str, Source); 2] {
    let openclaw = directory.join("openclaw.sqlite");
    let store = Connection::open(&openclaw).unwrap();
    store
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
             event_utf8_bytes INTEGER, navigation_json TEXT, PRIMARY KEY (session_id, seq)) STRICT;",
        )
        .unwrap();
    for (seq, event) in pi_entries(content).iter().enumerate() {
        store
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at) \
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![SESSION, seq as i64, event.to_string()],
            )
            .unwrap();
    }

    let opencode = directory.join("opencode.db");
    let store = Connection::open(&opencode).unwrap();
    store
        .execute_batch(
            "CREATE TABLE session_v2 (id text PRIMARY KEY, project_id text NOT NULL, \
             workspace_id text, parent_id text, slug text NOT NULL, directory text NOT NULL, \
             path text, title text, version text NOT NULL, agent text, model text, \
             time_created integer NOT NULL, time_updated integer NOT NULL);
             CREATE TABLE session_message (id text PRIMARY KEY, session_id text NOT NULL, \
             type text NOT NULL, seq integer NOT NULL, time_created integer NOT NULL, \
             time_updated integer NOT NULL, data text NOT NULL);
             INSERT INTO session_v2 VALUES ('ses_1', 'p', NULL, NULL, 's', '/synthetic', NULL, \
             't', '2.1.2', 'build', NULL, 1, 1);",
        )
        .unwrap();
    let data = json!({"time": {"created": 1, "completed": 2}, "agent": "build", "native": {},
        "model": {"id": "synthetic-model", "providerID": "synthetic"},
        "content": [{"type": "tool", "id": "call-1", "name": "synthetic_tool", "executed": true,
            "native": {}, "state": {"status": "completed", "input": {}, "metadata": {},
            "content": content}, "time": {"created": 1, "ran": 1, "completed": 2}}]});
    store
        .execute(
            "INSERT INTO session_message VALUES ('msg_1', 'ses_1', 'assistant', 1, 1, 1, ?1)",
            [data.to_string()],
        )
        .unwrap();

    let kind = SourceKind::Sqlite;
    [
        (
            "openclaw store",
            source(ClientId::OpenClaw, "openclaw.sqlite", kind, openclaw),
        ),
        (
            "opencode",
            source(ClientId::OpenCode, "opencode.sqlite", kind, opencode),
        ),
    ]
}

fn scan(pipeline: &Pipeline, source: &Source, case: &str) -> SourceScan {
    let mut scans = pipeline
        .scan_sources_detailed(
            std::slice::from_ref(source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap();
    let scan = scans.remove(0);
    assert!(scan.failure().is_none(), "{case}: {:?}", scan.failure());
    assert!(scan.quarantined().is_empty(), "{case}");
    scan
}

/// How many observations hold a source's one result: OpenCode's completed call
/// holds it as well as the result.
fn held(case: &str) -> usize {
    if case == "opencode" { 2 } else { 1 }
}

/// The `tool_result` evidence of a scan's detections, and its action findings.
fn findings(scan: &SourceScan) -> (Vec<String>, usize) {
    let events = scan
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap());
    let evidence = events
        .flat_map(|event| event["evidence"].as_array().cloned().unwrap_or_default())
        .filter(|evidence| evidence["field"] == "tool_result")
        .map(|evidence| evidence["redacted_value"].as_str().unwrap().to_owned())
        .collect();
    (evidence, scan.action_findings.len())
}

fn synthetic() -> Pipeline {
    Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULES)
        .build()
        .unwrap()
}

#[test]
fn text_blocks_beside_an_image_are_read_as_an_all_text_result_is() {
    let pipeline = synthetic();
    let texts = [text_block("first result-needle"), text_block("second")];
    let directory = tempfile::tempdir().unwrap();
    for (case, source) in sources(directory.path(), &json!(texts)) {
        let (evidence, actions) = findings(&scan(&pipeline, &source, case));
        assert_eq!(
            (evidence.len(), actions),
            (held(case), 1),
            "{case}: all text"
        );
    }
    for (order, blocks) in [
        ("image last", json!([texts[0], texts[1], image()])),
        ("image first", json!([image(), texts[0], texts[1]])),
        ("image between", json!([texts[1], image(), texts[0]])),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for (case, source) in sources(directory.path(), &blocks) {
            let (evidence, actions) = findings(&scan(&pipeline, &source, case));
            assert_eq!(
                (evidence.len(), actions),
                (held(case), 1),
                "{case}: {order}"
            );
            assert!(evidence[0].contains("result-needle"), "{case}: {order}");
            assert!(evidence[0].contains("second"), "{case}: {order}");
            assert!(!evidence[0].contains("cmVzdWx0"), "{case}: {order}");
        }
    }
}

/// An image's data is no text, whatever it holds, nor is a block of an
/// unknown type or a resource's `blob`.
#[test]
fn image_data_and_other_blocks_are_never_read_as_text() {
    let pipeline = synthetic();
    let mut plain = image();
    plain["data"] = json!("result-needle");
    let mut captioned = image();
    captioned["text"] = json!("result-needle");
    for blocks in [
        json!([plain, text_block("clean")]),
        json!([captioned, text_block("clean")]),
        json!([plain]),
        json!([{"type": "resource", "resource": {"uri": "synthetic:a", "blob": "result-needle"}},
            text_block("clean")]),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for (case, source) in sources(directory.path(), &blocks) {
            let scan = scan(&pipeline, &source, case);
            assert_eq!(findings(&scan), (vec![], 0), "{case}");
        }
    }
    let resource = json!([image(),
        {"type": "resource", "resource": {"uri": "synthetic:a", "text": "result-needle"}}]);
    let directory = tempfile::tempdir().unwrap();
    for (case, source) in sources(directory.path(), &resource) {
        let (evidence, actions) = findings(&scan(&pipeline, &source, case));
        assert_eq!(
            (evidence.len(), actions),
            (held(case), 1),
            "{case}: resource text"
        );
    }
}

/// Evidence from text beside an image is redacted, and found as often as in an
/// all-text result.
#[test]
fn a_token_beside_an_image_is_found_and_redacted() {
    let pipeline = Pipeline::builder().build().unwrap();
    let blocks = json!([image(), text_block(&format!("synthetic {TOKEN}"))]);
    let directory = tempfile::tempdir().unwrap();
    for (case, source) in sources(directory.path(), &blocks) {
        let scan = scan(&pipeline, &source, case);
        let (evidence, actions) = findings(&scan);
        assert_eq!((evidence.len(), actions), (held(case), 1), "{case}");
        let output = format!(
            "{}{:?}",
            serde_json::to_string(&scan.events).unwrap(),
            scan.action_findings
        );
        assert!(!output.contains(TOKEN), "{case}: token is redacted");
    }
}

/// A screenshot's data, past the structured string bound as a real one is.
fn screenshot() -> Value {
    json!({"type": "image", "data": "QUJD".repeat(4_000), "mimeType": "image/png"})
}

fn resource(text: &str) -> Value {
    json!({"type": "resource", "resource": {"uri": "synthetic:page", "text": text}})
}

/// A long page beside a screenshot has the limit of direct result text: it is
/// read whole, past and across the structured bound of 4,096 bytes.
#[test]
fn a_long_page_beside_an_image_is_read_whole_and_redacted() {
    let bundled = Pipeline::builder().build().unwrap();
    let synthetic = synthetic();
    let page = |before: usize, text: &str, after: usize| {
        format!("{} {text} {}", "x".repeat(before), "y".repeat(after))
    };
    for (place, before, after) in [
        ("past the old cut", 6_000, 100),
        ("across the old cut", 4_080, 5_000),
        ("at the end of a full page", 58_000, 0),
    ] {
        let text = page(before, &format!("{TOKEN} result-needle"), after);
        for (kind, blocks) in [
            ("text", json!([text_block(&text), screenshot()])),
            ("resource", json!([screenshot(), resource(&text)])),
        ] {
            let directory = tempfile::tempdir().unwrap();
            for (case, source) in sources(directory.path(), &blocks) {
                let read = scan(&synthetic, &source, case);
                let (evidence, actions) = findings(&read);
                assert_eq!(
                    (evidence.len(), actions),
                    (held(case), 1),
                    "{case}: {kind} {place}"
                );
                let found = scan(&bundled, &source, case);
                let (evidence, actions) = findings(&found);
                assert_eq!(
                    (evidence.len(), actions),
                    (held(case), 1),
                    "{case}: token, {kind} {place}"
                );
                let output = format!(
                    "{}{:?}",
                    serde_json::to_string(&found.events).unwrap(),
                    found.action_findings
                );
                assert!(!output.contains(TOKEN), "{case}: {kind} {place}");
                assert!(!output.contains("QUJDQUJD"), "{case}: {kind} {place}");
            }
        }
    }
}

/// All text blocks of a result share the one limit: past it the largest is
/// replaced and reported, and the rest is read.
#[test]
fn text_blocks_past_their_shared_limit_are_replaced_and_reported() {
    let pipeline = synthetic();
    let small = format!("result-needle {}", "x".repeat(25_000));
    let large = "y".repeat(45_000);
    for (case, blocks, found) in [
        (
            "shared",
            json!([text_block(&small), image(), text_block(&large)]),
            true,
        ),
        (
            "resource",
            json!([resource(&large), image(), text_block(&small)]),
            true,
        ),
        (
            "one over",
            json!([
                image(),
                text_block(&format!("result-needle {}", "x".repeat(65_536)))
            ]),
            false,
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for (source_case, source) in sources(directory.path(), &blocks) {
            let read = scan(&pipeline, &source, source_case);
            let (evidence, actions) = findings(&read);
            let expected = if found {
                (held(source_case), 1)
            } else {
                (0, 0)
            };
            assert_eq!((evidence.len(), actions), expected, "{source_case}: {case}");
            let [unit] = read.bounded_units() else {
                panic!("{source_case}: {case}: {:?}", read.bounded_units())
            };
            assert_eq!(unit.target.as_str(), "result", "{source_case}: {case}");
        }
    }
}

/// Reading long pages does not use up a session's evaluation work.
#[test]
fn a_session_of_long_pages_beside_images_is_evaluated() {
    let pipeline = Pipeline::builder().build().unwrap();
    let page = "synthetic page text\n".repeat(2_800);
    let lines = (0..64)
        .map(|index| {
            let last = if index == 63 { TOKEN } else { "end" };
            json!({"type": "user", "uuid": format!("u{index}"), "sessionId": SESSION,
                "timestamp": TIME, "message": {"role": "user", "content": [{
                    "type": "tool_result", "tool_use_id": format!("call-{index}"),
                    "content": [text_block(&format!("{page}{last}")), image()]}]}})
        })
        .collect::<Vec<_>>();
    let directory = tempfile::tempdir().unwrap();
    let source = jsonl(
        directory.path(),
        ClientId::Claude,
        "claude.projects",
        &lines,
    );
    let read = scan(&pipeline, &source, "claude");
    assert!(read.bounded_units().is_empty());
    assert_eq!(findings(&read).0.len(), 1);
}

/// One tool result with `response`, as current Qwen Code records it.
fn qwen_response(directory: &Path, response: &Value) -> Source {
    let record = json!({"uuid": "t1", "parentUuid": null, "sessionId": SESSION, "timestamp": TIME,
        "type": "tool_result", "cwd": "/synthetic", "version": "0.25.1",
        "message": {"role": "user", "parts": [{"functionResponse": {
            "id": "call-1", "name": "synthetic_tool", "response": response}}]}});
    jsonl(directory, ClientId::Qwen, "qwen.projects", &[record])
}

/// A Copilot call and its completion with `outcome`'s members.
fn copilot_completion(directory: &Path, outcome: Value) -> Source {
    let event = |id: u32, kind: &str, data: Value| {
        json!({"type": kind, "data": data, "timestamp": TIME, "parentId": null,
            "id": format!("00000000-0000-4000-8000-{id:012}")})
    };
    let mut completed = json!({"toolCallId": "call-1", "turnId": "0"});
    completed
        .as_object_mut()
        .unwrap()
        .extend(outcome.as_object().unwrap().clone());
    let lines = [
        event(
            1,
            "session.start",
            json!({"sessionId": SESSION, "version": 1}),
        ),
        event(
            2,
            "assistant.message",
            json!({"content": "", "toolRequests": [
                {"toolCallId": "call-1", "name": "view", "type": "function", "arguments": {}}]}),
        ),
        event(3, "tool.execution_complete", completed),
    ];
    let home = directory.join(".copilot/session-state").join(SESSION);
    std::fs::create_dir_all(&home).unwrap();
    let source = jsonl(&home, ClientId::Copilot, "copilot.session_events", &lines);
    let path = home.join("events.jsonl");
    std::fs::rename(&source.path, &path).unwrap();
    Source { path, ..source }
}

/// Qwen Code wraps a result's text in an object, and Copilot puts a failed
/// call's in its error. Both are the result's text, long output included.
#[test]
fn qwen_results_and_failed_copilot_calls_are_read_and_redacted() {
    let bundled = Pipeline::builder().build().unwrap();
    let synthetic = synthetic();
    let long = "row ".repeat(5_000);
    for text in [
        format!("result-needle {TOKEN}"),
        format!("result-needle {TOKEN} {long}"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let at = |name: &str| {
            let path = directory.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        for (case, source) in [
            (
                "qwen output",
                qwen_response(&at("output"), &json!({"output": text})),
            ),
            (
                "qwen error",
                qwen_response(&at("error"), &json!({"error": text})),
            ),
            (
                "copilot failure",
                copilot_completion(
                    &at("failure"),
                    json!({"success": false, "error": {"message": text, "code": "failure"}}),
                ),
            ),
            (
                "copilot result",
                copilot_completion(
                    &at("result"),
                    json!({"success": true, "result": {"content": text}}),
                ),
            ),
        ] {
            let read = scan(&synthetic, &source, case);
            assert!(read.bounded_units().is_empty(), "{case}");
            let (evidence, actions) = findings(&read);
            assert_eq!((evidence.len(), actions), (1, 1), "{case}");
            let found = scan(&bundled, &source, case);
            assert_eq!(findings(&found).0.len(), 1, "{case}: token");
            let output = format!(
                "{}{:?}",
                serde_json::to_string(&found.events).unwrap(),
                found.action_findings
            );
            assert!(!output.contains(TOKEN), "{case}: token is redacted");
        }
    }
}

#[path = "result_text/credential_shapes.rs"]
mod credential_shapes;
#[path = "result_text/cut_characters.rs"]
mod cut_characters;
#[path = "result_text/long_texts.rs"]
mod long_texts;
#[path = "result_text/saved_results.rs"]
mod saved_results;
#[path = "result_text/unread_blocks.rs"]
mod unread_blocks;
