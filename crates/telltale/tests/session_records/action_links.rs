//! `ActionFinding::session_record_link`: an action on a tool request and the
//! record of that call carry the same ordinal and key. Every store is
//! synthetic; commands are data and nothing runs them.
//!
//! Expected ordinals are written out, because the scan and the reader compute
//! them with the same code.

use std::collections::BTreeSet;

use super::*;
use telltale_core::{ActionFinding, DetailedEvaluationOptions, SessionRecordLink, SourceScan};
use telltale_schema::observation::ObservedAt;
use telltale_sources::acquisition::{AcquisitionOptions, acquire_source};

/// Fires on a requested command, a returned result and a user prompt.
const RULES: &str = r#"
title: Synthetic command
id: 00000000-0000-4000-8000-000000000001
name: synthetic.link.command
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.command|re: 'needle|echo synthetic|deploy'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
---
title: Synthetic result
id: 00000000-0000-4000-8000-000000000002
name: synthetic.link.result
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.result|re: 'synthetic-result-body'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
---
title: Synthetic prompt
id: 00000000-0000-4000-8000-000000000003
name: synthetic.link.prompt
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection:
        - message.user_text|re: 'deploy'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
"#;
const COMMAND: &str = "synthetic.link.command";
const RESULT: &str = "synthetic.link.result";
const PROMPT: &str = "synthetic.link.prompt";

fn pipeline() -> Pipeline {
    Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULES)
        .build()
        .unwrap()
}

fn scan(source: &Source) -> SourceScan {
    let mut options = DetailedEvaluationOptions::default();
    options.process_chain = true;
    let scan = pipeline()
        .scan_sources_detailed(std::slice::from_ref(source), &options)
        .unwrap()
        .remove(0);
    assert!(scan.failure().is_none(), "scan");
    scan
}

fn actions<'a>(scan: &'a SourceScan, rule: &str) -> Vec<&'a ActionFinding> {
    scan.action_findings
        .iter()
        .filter(|action| action.rule_ids().iter().any(|id| id == rule))
        .collect()
}

fn link(action: &ActionFinding) -> &SessionRecordLink {
    action.session_record_link().expect("linked")
}

fn acquisition() -> AcquisitionOptions {
    AcquisitionOptions::new(ObservedAt::new("2026-12-01T00:00:00Z").unwrap())
}

/// `(session, call id, ordinal)` of every linked action. The call id is the
/// one the source reports for the action's own observation, so it tells equal
/// calls apart without the link.
fn placed(source: &Source, scan: &SourceScan) -> BTreeSet<(String, String, u64)> {
    let batch = acquire_source(source, acquisition()).unwrap();
    scan.action_findings
        .iter()
        .filter_map(|action| {
            let link = action.session_record_link()?;
            let observation = batch
                .observations
                .iter()
                .find(|observation| observation.observation_id() == action.observation_id())
                .unwrap();
            Some((
                action.session_id().unwrap().to_owned(),
                observation.correlation().call_id()?.value().to_owned(),
                link.ordinal(),
            ))
        })
        .collect()
}

fn places(expected: &[(&str, &str, u64)]) -> BTreeSet<(String, String, u64)> {
    expected
        .iter()
        .map(|(session, call, ordinal)| ((*session).to_owned(), (*call).to_owned(), *ordinal))
        .collect()
}

/// `(ordinal, key, text)` of every tool call the reader returns for
/// `options`, over as many pages as it takes.
fn calls(source: &Source, options: &SessionRecordOptions) -> Vec<(u64, String, String)> {
    let mut options = options.clone();
    let mut calls = Vec::new();
    loop {
        let page = read(source, &options).unwrap();
        for record in page.records() {
            if record.kind() == SessionRecordKind::ToolCall {
                calls.push((
                    record.ordinal(),
                    record.record_key().to_owned(),
                    record.text().to_owned(),
                ));
            }
        }
        if !page.has_more() {
            return calls;
        }
        options.after_ordinal = page.next_after_ordinal();
        options.after_record_key = page.next_after_record_key().map(str::to_owned);
    }
}

/// The text of the one tool call with the action's ordinal and key.
fn joined<'a>(action: &ActionFinding, calls: &'a [(u64, String, String)]) -> &'a str {
    let link = link(action);
    let key = link.record_key().expect("keyed");
    let matches = calls
        .iter()
        .filter(|(ordinal, record_key, _)| *ordinal == link.ordinal() && record_key == key)
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "ordinal {} joins once", link.ordinal());
    &matches[0].2
}

fn claude(lines: &[Value]) -> (tempfile::TempDir, Source) {
    let root = tempfile::tempdir().unwrap();
    let path = write(
        root.path(),
        ".claude/projects/synthetic/session.jsonl",
        &jsonl(lines),
    );
    let source = source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path);
    (root, source)
}

/// A Claude row of `session`, every one at the same second.
fn row(session: &str, id: &str, role: &str, content: Value) -> Value {
    json!({"type":role,"sessionId":session,"uuid":id,"timestamp":"2026-11-20T10:00:01Z",
        "message":{"role":role,"content":content}})
}

fn call(id: &str, command: &str) -> Value {
    json!({"type":"tool_use","id":id,"name":"Bash","input":{"command":command}})
}

fn result(id: &str) -> Value {
    json!({"type":"tool_result","tool_use_id":id,"content":RESULT_MARKER})
}

/// A paginated Codex rollout of session `s`, every item at the same second.
fn codex(lines: &[Value]) -> (tempfile::TempDir, Source) {
    let root = tempfile::tempdir().unwrap();
    let mut rows = vec![
        json!({"type":"session_meta","timestamp":"2026-11-20T10:00:00Z",
            "payload":{"id":"s","session_id":"s","history_mode":"paginated"}}),
    ];
    rows.extend_from_slice(lines);
    for (ordinal, row) in rows.iter_mut().enumerate() {
        row["ordinal"] = json!(ordinal);
    }
    let body = jsonl(&rows);
    let path = write(
        root.path(),
        ".codex/sessions/2026/11/20/rollout-synthetic.jsonl",
        &body,
    );
    let source = source(ClientId::Codex, "codex.sessions", SourceKind::Jsonl, path);
    (root, source)
}

fn item(payload: Value) -> Value {
    json!({"type":"response_item","timestamp":"2026-11-20T10:00:01Z","payload":payload})
}

/// Calls of one second between messages, two of them alike, and one result.
fn one_second(client: ClientId) -> (tempfile::TempDir, Source) {
    if client == ClientId::Claude {
        return claude(&[
            row("s", "u1", "user", json!("deploy these")),
            row(
                "s",
                "a1",
                "assistant",
                json!([{"type":"text","text":"first"}, call("c1", "echo needle one"), call("c2", "echo needle twin")]),
            ),
            row(
                "s",
                "a2",
                "assistant",
                json!([{"type":"text","text":"between"}]),
            ),
            row(
                "s",
                "a3",
                "assistant",
                json!([call("c3", "echo needle twin")]),
            ),
            row("s", "r1", "user", json!([result("c1")])),
            row(
                "s",
                "a4",
                "assistant",
                json!([call("c4", "echo needle last")]),
            ),
        ]);
    }
    let call = |id: &str, command: &str| {
        item(
            json!({"type":"function_call","name":"shell_command","call_id":id,
            "arguments":json!({"command":command}).to_string()}),
        )
    };
    codex(&[
        item(
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"deploy these"}]}),
        ),
        call("c1", "echo needle one"),
        call("c2", "echo needle twin"),
        item(
            json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":"between"}]}),
        ),
        call("c3", "echo needle twin"),
        item(json!({"type":"function_call_output","call_id":"c1","output":RESULT_MARKER})),
        call("c4", "echo needle last"),
    ])
}

#[test]
fn calls_of_one_second_join_their_records_by_ordinal_and_key() {
    // A whole read numbers every observation, shown or not. Each Claude row
    // is a message before its calls, so the twins' rows start at 1 and 5; a
    // Codex item is one observation.
    for (client, [one, twin, other_twin, last]) in [
        (ClientId::Claude, [2, 3, 6, 9]),
        (ClientId::Codex, [1, 2, 4, 6]),
    ] {
        let label = client.as_str();
        let (_root, source) = one_second(client);
        let scan = scan(&source);
        let commands = actions(&scan, COMMAND);
        assert_eq!(commands.len(), 4, "{label}: commands");
        assert_eq!(
            placed(&source, &scan),
            places(&[
                ("s", "c1", one),
                ("s", "c2", twin),
                ("s", "c3", other_twin),
                ("s", "c4", last),
            ]),
            "{label}"
        );

        let bounded = transcript(None);
        let mut small = with_results(None);
        small.max_records = 1;
        small.max_record_bytes = 64;
        small.max_total_bytes = 64;
        let mut full = SessionRecordOptions::full_transcript();
        full.max_records = 2;
        for (mode, options) in [("bounded", bounded), ("small", small), ("full", full)] {
            let calls = calls(&source, &options);
            let read = calls
                .iter()
                .map(|(ordinal, ..)| *ordinal)
                .collect::<Vec<_>>();
            assert_eq!(read, [one, twin, other_twin, last], "{label} {mode}");
            for ((_, _, text), word) in calls.iter().zip(["one", "twin", "twin", "last"]) {
                assert!(text.contains(word), "{label} {mode}: {word}");
            }
            for action in &commands {
                joined(action, &calls);
            }
        }

        // The twins share a key, so only the ordinal tells them apart.
        let mut links = commands.iter().map(|a| link(a)).collect::<Vec<_>>();
        links.sort_by_key(|link| link.ordinal());
        assert_eq!(links[1].record_key(), links[2].record_key(), "{label}");
        assert_ne!(links[0].record_key(), links[1].record_key(), "{label}");

        // Neither a result stored on its own nor a prompt names a call.
        for rule in [RESULT, PROMPT] {
            let others = actions(&scan, rule);
            assert_eq!(others.len(), 1, "{label}: {rule}");
            assert_eq!(others[0].session_record_link(), None, "{label}: {rule}");
        }

        // A read that leaves the calls out returns none of them.
        let mut earlier = transcript(None);
        earlier.until = Some("2026-11-20T10:00:00Z".to_owned());
        let mut later = transcript(None);
        later.since = Some("2026-11-20T10:00:02Z".to_owned());
        let mut prompts = transcript(None);
        prompts.content.tool_calls = false;
        for (mode, options) in [("earlier", earlier), ("later", later), ("prompts", prompts)] {
            assert!(calls(&source, &options).is_empty(), "{label} {mode}");
        }
        // A whole read after them still holds every call.
        let calls = calls(&source, &transcript(None));
        for action in &commands {
            joined(action, &calls);
        }
    }
}

#[test]
fn every_source_read_whole_links_its_call_and_not_its_result() {
    for case in cases() {
        let root = tempfile::tempdir().unwrap();
        // The reader finds the session by the id the action reports.
        let renamed = |text: &str| text.replace(case.session, MIXED_CASE);
        let path = write(root.path(), &renamed(case.relative), &renamed(&case.body));
        let source = source(case.client, case.source_id, case.kind, path);
        let scan = scan(&source);
        let commands = actions(&scan, COMMAND);
        assert_eq!(commands.len(), 1, "{}", case.id);
        let mut options = transcript(Some(root.path()));
        options.session_id = commands[0].session_id().map(str::to_owned);
        let calls = calls(&source, &options);
        assert_eq!(calls.len(), 1, "{}", case.id);
        joined(commands[0], &calls);
        let ordinal = match case.id {
            // The prompt, then the message whose row holds the call.
            "claude.projects" | "pi.sessions" => 2,
            _ => 1,
        };
        assert_eq!(link(commands[0]).ordinal(), ordinal, "{}", case.id);
        for action in actions(&scan, RESULT) {
            assert_eq!(action.session_record_link(), None, "{}: result", case.id);
        }
    }
}

/// A record that is not read takes no ordinal, and a call with a replaced
/// argument keeps its own: both reads number them alike.
#[test]
fn calls_around_a_quarantined_record_and_a_replaced_argument_are_linked() {
    let mut replaced = call("c2", "echo needle two");
    replaced["input"]["synthetic_note"] = json!("z".repeat(5_000));
    let (_root, source) = claude(&[
        row(
            "s",
            "a1",
            "assistant",
            json!([call("c1", "echo needle one")]),
        ),
        json!({"type":"synthetic-future-record","sessionId":"s","uuid":"x"}),
        row("s", "a2", "assistant", json!([replaced])),
        row(
            "s",
            "a3",
            "assistant",
            json!([call("c3", "echo needle last")]),
        ),
    ]);
    let scan = scan(&source);
    assert_eq!(scan.quarantined().len(), 1);
    assert_eq!(scan.bounded_units().len(), 1);
    assert_eq!(
        placed(&source, &scan),
        places(&[("s", "c1", 1), ("s", "c2", 3), ("s", "c3", 5)])
    );
    let calls = calls(&source, &transcript(None));
    for (action, word) in actions(&scan, COMMAND).iter().zip(["one", "two", "last"]) {
        let text = joined(action, &calls);
        assert!(text.contains(word) && !text.contains("zzzz"), "{word}");
    }
}

/// A Qwen or OpenClaw message over the message bound is left out by itself
/// and takes no ordinal: the calls around it are found, placed and linked.
#[test]
fn calls_around_an_oversized_message_are_linked() {
    let huge = "z".repeat(300_000);
    let time = "2026-11-20T10:00:01Z";
    let qwen_call = |id: &str, command: &str| {
        json!({"uuid":id,"parentUuid":null,"sessionId":"s","timestamp":time,"type":"assistant","message":{"role":"model","parts":[
        {"functionCall":{"id":id,"name":"run_shell_command","args":{"command":command}}}]}})
    };
    let openclaw_call = |id: &str, command: &str| json!({"type":"tool_call","sessionId":"s","timestamp":time,"name":"exec","tool_call_id":id,"input":{"command":command}});
    let cases = [
        (
            ClientId::Qwen,
            [
                qwen_call("c1", "echo needle one"),
                json!({"uuid":"u1","parentUuid":null,"sessionId":"s","timestamp":time,"type":"user","message":{"role":"user","parts":[{"text":huge}]}}),
                qwen_call("c2", "echo needle last"),
            ],
            // Each record is a message and its call.
            [1, 3],
        ),
        (
            ClientId::OpenClaw,
            [
                openclaw_call("c1", "echo needle one"),
                json!({"type":"user","sessionId":"s","timestamp":time,"content":huge}),
                openclaw_call("c2", "echo needle last"),
            ],
            [0, 1],
        ),
    ];
    for (client, lines, [first, last]) in cases {
        let case = cases_of(client);
        let root = tempfile::tempdir().unwrap();
        let path = write(root.path(), case.relative, &jsonl(&lines));
        let source = source(case.client, case.source_id, case.kind, path);
        let scan = scan(&source);
        let [unit] = scan.quarantined() else {
            panic!("{}: one quarantined unit", case.id)
        };
        let code = match client {
            ClientId::Qwen | ClientId::OpenClaw => "unusable_content",
            _ => "unbounded_value",
        };
        assert_eq!((unit.code, unit.source_sequence), (code, 1));
        assert_eq!(
            placed(&source, &scan),
            places(&[("s", "c1", first), ("s", "c2", last)]),
            "{}",
            case.id
        );
        let calls = calls(&source, &transcript(None));
        for (action, word) in actions(&scan, COMMAND).iter().zip(["one", "last"]) {
            assert!(joined(action, &calls).contains(word), "{}", case.id);
        }
        let page = read(&source, &transcript(None)).unwrap();
        assert_eq!(page.quarantined_units(), 1, "{}", case.id);
    }
}

/// A call that loses more arguments than it records keeps its command, and
/// its finding still names its record. A path and a URL are kept as well, and
/// the record is marked.
#[test]
fn a_call_with_too_many_oversized_arguments_keeps_its_operands_and_link() {
    let time = "2026-11-20T10:00:01Z";
    for count in [16, 17, 200] {
        for prefix in ["a", "z"] {
            let with = |key: &str| {
                let mut arguments = json!({key: "echo needle one", "path": "notes.txt", "url": "https://host.example.invalid/x"});
                for index in 0..count {
                    arguments[format!("{prefix}{index:03}")] = json!("other words ".repeat(420));
                }
                arguments
            };
            for (client, lines) in [
                (
                    ClientId::Claude,
                    vec![
                        json!({"type":"assistant","sessionId":"s","uuid":"a1","timestamp":time,"message":{"role":"assistant","content":[
                            {"type":"tool_use","id":"c1","name":"Bash","input":with("command")}]}}),
                    ],
                ),
                (
                    ClientId::Codex,
                    vec![
                        json!({"type":"session_meta","timestamp":time,"payload":{"id":"s","session_id":"s"}}),
                        json!({"type":"response_item","timestamp":time,"payload":{"type":"function_call","name":"exec_command","call_id":"c1","arguments":with("cmd").to_string()}}),
                    ],
                ),
                (
                    ClientId::OpenClaw,
                    vec![
                        json!({"type":"tool_call","sessionId":"s","timestamp":time,"name":"exec","tool_call_id":"c1","input":with("command")}),
                    ],
                ),
            ] {
                let case = cases_of(client);
                let label = format!("{} {count} {prefix}", case.id);
                let root = tempfile::tempdir().unwrap();
                let path = write(root.path(), case.relative, &jsonl(&lines));
                let source = source(case.client, case.source_id, case.kind, path);
                let scan = scan(&source);
                assert!(scan.quarantined().is_empty(), "{label}");
                assert_eq!(scan.bounded_units().len(), 1, "{label}");
                let actions = actions(&scan, COMMAND);
                assert_eq!(actions.len(), 1, "{label}");
                let calls = calls(&source, &transcript(None));
                let text = joined(actions[0], &calls);
                for kept in ["echo needle one", "notes.txt"] {
                    assert!(text.contains(kept), "{label}: {kept}");
                }
                let page = read(&source, &SessionRecordOptions::full_transcript()).unwrap();
                let call = page
                    .records()
                    .iter()
                    .find(|record| record.kind() == SessionRecordKind::ToolCall)
                    .unwrap();
                assert!(call.truncated(), "{label}: marked");
            }
        }
    }
}

fn cases_of(client: ClientId) -> Case {
    cases()
        .into_iter()
        .find(|case| case.client == client)
        .unwrap()
}

/// The key is computed over redacted text, so both sides have to redact a
/// credential directly after an escape alike.
#[test]
fn credentials_after_escapes_are_redacted_as_the_reader_does() {
    let tail = "FAKEsynthetic0".repeat(2);
    let secret = format!("gho_{tail}");
    let commands = [
        "\n",
        "\t",
        "\u{1b}[32m",
        r"\n",
        r"\x0a",
        r"\u001b[32m",
        "%0A",
        "[32m",
        " https://h.example.invalid/%0A",
    ]
    .map(|escape| format!("echo needle{escape}{secret}{escape}{secret} last"));
    let claude_calls = commands
        .iter()
        .map(|command| call("c", command))
        .collect::<Vec<_>>();
    let codex_calls = commands
        .iter()
        .map(|command| {
            item(
                json!({"type":"function_call","name":"shell_command","call_id":"c",
                "arguments":json!({"command":command}).to_string()}),
            )
        })
        .collect::<Vec<_>>();
    for (_root, source) in [
        claude(&[row("s", "a1", "assistant", json!(claude_calls))]),
        codex(&codex_calls),
    ] {
        let label = source.client.as_str();
        let scan = scan(&source);
        let found = actions(&scan, COMMAND);
        assert_eq!(found.len(), commands.len(), "{label}");
        let calls = calls(&source, &transcript(None));
        for action in found {
            let text = joined(action, &calls);
            assert!(text.contains("needle"), "{label}: {text}");
            assert!(text.contains("[redacted-"), "{label}: {text}");
            assert!(!text.contains(&tail), "{label}: {text}");
        }
    }
    // One line past the record bound, which the reader withholds whole.
    let long = format!("echo needle\n{secret}\n{}", "plain words ".repeat(1_000));
    let (_root, source) = claude(&[row("s", "a1", "assistant", json!([call("c", &long)]))]);
    let scan = scan(&source);
    let text = joined(
        actions(&scan, COMMAND)[0],
        &calls(&source, &transcript(None)),
    )
    .to_owned();
    assert!(!text.contains("needle") && !text.contains(&tail));
}

/// Calls of one row; every action keeps the ordinal of its call, and a call
/// whose arguments do not fit what is left of the text bound has no key.
#[test]
fn a_call_past_the_text_bound_keeps_its_ordinal_and_takes_none_from_later_ones() {
    // One long line with a percent escape, which was once slow to redact.
    let line = format!("echo needle {}%20", ",".repeat(45_000));
    let long = format!("echo needle {}", "word ".repeat(6_000));
    // Arguments of 64 KiB less 29 bytes; those of the last call take 30.
    let text = |command: &str| json!({ "command": command }).to_string().len();
    let (start, last) = ("echo needle ", "echo needle last");
    let full = format!("{start}{}", "x".repeat(64 * 1024 - 29 - text(start)));
    assert_eq!((text(&full), text(last)), (64 * 1024 - 29, 30));
    // A shorter call after one that does not fit, and calls after one that
    // uses the bound up.
    let cases = [
        ([&*line, &long, last], &[1, 3][..]),
        ([&*full, "echo needle later", last], &[1]),
    ];
    for (commands, keyed) in cases {
        let content = (1..)
            .zip(commands)
            .map(|(n, text)| call(&format!("c{n}"), text));
        let row = row("s", "a1", "assistant", json!(content.collect::<Vec<_>>()));
        let (_root, source) = claude(&[row]);
        let scan = scan(&source);
        assert_eq!(actions(&scan, COMMAND).len(), 3, "{keyed:?}");
        // The row's message is record 0, and its calls follow it.
        let expected = places(&[("s", "c1", 1), ("s", "c2", 2), ("s", "c3", 3)]);
        assert_eq!(placed(&source, &scan), expected, "{keyed:?}");
        let calls = calls(&source, &transcript(None));
        let mut found = Vec::new();
        for action in actions(&scan, COMMAND) {
            if link(action).record_key().is_some() {
                joined(action, &calls);
                found.push(link(action).ordinal());
            }
        }
        found.sort_unstable();
        assert_eq!(found, keyed);
    }
}

/// Codex keeps a completed standalone search as a result of its own when the
/// `web.run` call with its id comes later, or the call with its id is of
/// another tool. Sharing an id does not make it that call's result.
#[test]
fn a_result_that_shares_a_call_id_with_another_call_is_not_linked() {
    let search = json!({"type":"event_msg","timestamp":"2026-11-20T10:00:01Z","payload":{
        "type":"item_completed","thread_id":"s","turn_id":"t","item":{
            "type":"Extension","kind":"web.search","id":"call-search","query":"synthetic detail",
            "action":{"type":"search","query":"synthetic detail"},
            "results":[{"title":RESULT_MARKER}]}}});
    let call = |namespace: Option<&str>, name: &str| {
        let mut call = json!({"type":"function_call","name":name,"call_id":"call-search",
            "arguments":"{\"command\":\"echo needle\"}"});
        if let Some(namespace) = namespace {
            call["namespace"] = json!(namespace);
        }
        item(call)
    };
    for (label, lines) in [
        ("later", [search.clone(), call(Some("web"), "run")]),
        ("no namespace", [call(None, "run"), search.clone()]),
        ("other name", [call(Some("web"), "open"), search.clone()]),
        ("other namespace", [call(Some("mcp__web"), "run"), search]),
    ] {
        let (_root, source) = codex(&lines);
        let scan = scan(&source);
        let results = actions(&scan, RESULT);
        assert_eq!(results.len(), 1, "{label}: result");
        assert_eq!(results[0].tool_name(), Some("web_search"), "{label}");
        assert_eq!(results[0].session_record_link(), None, "{label}");
    }
}

#[test]
fn process_chain_actions_link_the_call_they_anchor_on() {
    let (_root, source) = claude(&[
        row(
            "s",
            "a1",
            "assistant",
            json!([call("c1", "echo unrelated")]),
        ),
        row(
            "s",
            "a2",
            "assistant",
            json!([call("c2", "cmd.exe /c hostname && cmd.exe /c whoami")]),
        ),
    ]);
    let scan = scan(&source);
    let calls = calls(&source, &transcript(None));
    let mut chains = 0;
    for action in &scan.action_findings {
        assert_eq!(action.detector_kind(), "process_chain");
        assert!(joined(action, &calls).contains("whoami"));
        chains += 1;
    }
    assert!(chains > 0, "a process-chain action");
}

/// Hook journals are no transcripts, so their actions name no record. That is no
/// omission, or no scan of one would ever be complete.
#[cfg(feature = "hooks")]
#[test]
fn hook_journal_actions_are_not_linked() {
    let (_root, mut source) = one_second(ClientId::Claude);
    source.source_id = "claude.hooks".to_owned();
    let scan = scan(&source);
    assert_eq!(actions(&scan, COMMAND).len(), 4);
    assert!(
        scan.action_findings
            .iter()
            .all(|action| action.session_record_link().is_none())
    );
    assert!(scan.omissions().is_empty());
    assert_eq!(
        read(&source, &transcript(None)).err(),
        Some("unsupported_source_identity")
    );
}

#[cfg(feature = "opencode-sqlite")]
#[path = "action_links_stores.rs"]
mod stores;
