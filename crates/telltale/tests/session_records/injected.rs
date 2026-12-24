//! User-role text the harness wrote: labelled, never hidden, and never decided
//! by text a user can type where the harness marks its own records. Every
//! store is synthetic.

use super::*;
use telltale_core::SessionRecordInjection::{self, Marked, TextForm};

/// The page's user messages with their labels, in store order.
fn prompts(client: ClientId, lines: &[Value]) -> Vec<(String, Option<SessionRecordInjection>)> {
    let page = page(client, lines);
    page.records()
        .iter()
        .filter(|record| record.kind() == SessionRecordKind::UserMessage)
        .map(|record| (record.text().to_owned(), record.injected()))
        .collect()
}

fn page(client: ClientId, lines: &[Value]) -> SessionRecordPage {
    let case = cases()
        .into_iter()
        .find(|case| case.client == client)
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = write(root.path(), case.relative, &jsonl(lines));
    let source = source(case.client, case.source_id, case.kind, path);
    let page = read(&source, &SessionRecordOptions::full_transcript())
        .unwrap_or_else(|code| panic!("{}: read: {code}", case.id));
    assert_eq!(page.quarantined_units(), 0, "{}", case.id);
    page
}

fn labels(client: ClientId, lines: &[Value]) -> Vec<Option<SessionRecordInjection>> {
    prompts(client, lines)
        .into_iter()
        .map(|(_, label)| label)
        .collect()
}

fn codex(messages: &[(&[&str], Option<Value>)]) -> Vec<Value> {
    let mut lines = vec![
        json!({"type":"session_meta","timestamp":"2026-11-20T10:00:00Z","payload":{"id":"synthetic-codex","session_id":"synthetic-codex"}}),
    ];
    for (parts, kinds) in messages {
        let content: Vec<Value> = parts
            .iter()
            .map(|text| json!({"type":"input_text","text":text}))
            .collect();
        let mut payload = json!({"type":"message","role":"user","content":content});
        if let Some(kinds) = kinds {
            payload["internal_chat_message_metadata_passthrough"] =
                json!({"content_item_kinds": kinds});
        }
        lines.push(
            json!({"type":"response_item","timestamp":"2026-11-20T10:00:01Z","payload":payload}),
        );
    }
    lines
}

const ENVIRONMENT: &str = "<environment_context>\n  <cwd>/synthetic</cwd>\n</environment_context>";
const AGENTS: &str =
    "# AGENTS.md instructions for /synthetic\n\n<INSTRUCTIONS>\nBe brief.\n</INSTRUCTIONS>";

/// The kinds Codex stores decide, whatever the text looks like.
#[test]
fn codex_content_kinds_decide_over_the_text() {
    let cases: Vec<(&[&str], Value, Option<SessionRecordInjection>)> = vec![
        (
            &[AGENTS, ENVIRONMENT],
            json!(["agents_md.instructions", "environments.environment_context"]),
            Some(Marked),
        ),
        // No known text form: only the kind tells.
        (
            &["Plain context."],
            json!(["memories.instructions"]),
            Some(Marked),
        ),
        // A user types a look-alike: Codex marks it as the user's.
        (&[ENVIRONMENT], json!(["user.text"]), None),
        // A prompt sent together with context is the user's.
        (
            &[ENVIRONMENT, "Fix it."],
            json!(["environments.environment_context", "user.text"]),
            None,
        ),
        // What Codex itself does not know may be the user's.
        (&[ENVIRONMENT], json!(["unknown"]), None),
        (&["[image]"], json!(["images.unsupported"]), None),
        (&["ls output"], json!(["shell.user_command"]), None),
        // Nor is a kind Telltale does not know taken as Codex's.
        (&[ENVIRONMENT], json!(["future.kind"]), None),
        // Kinds that do not fit the content contradict it.
        (
            &[ENVIRONMENT, ENVIRONMENT],
            json!(["agents_md.instructions"]),
            None,
        ),
        (&[ENVIRONMENT], json!("agents_md.instructions"), None),
        (&[ENVIRONMENT], json!([5]), None),
        // None at all is an older rollout.
        (&[ENVIRONMENT], json!([]), Some(TextForm)),
    ];
    for (parts, kinds, expected) in cases {
        let lines = codex(&[(parts, Some(kinds.clone()))]);
        let prompts = prompts(ClientId::Codex, &lines);
        assert_eq!(prompts.len(), 1, "{kinds}");
        assert_eq!(prompts[0].1, expected, "{kinds}");
        // Labelled or not, the text stays.
        assert!(prompts[0].0.starts_with(&parts[0][..7]), "{kinds}");
    }
}

/// Older rollouts have no kinds: text that is wholly one of Codex's own forms
/// is labelled as such, and the text stays.
#[test]
fn codex_text_forms_are_labelled_without_kinds() {
    let external = "<external_synthetic>value</external_synthetic>";
    let turn = "<turn_aborted>\nInterrupted.\n</turn_aborted>";
    let old = "<user_instructions>\nBe brief.\n</user_instructions>";
    for text in [ENVIRONMENT, AGENTS, external, turn, old] {
        let prompts = prompts(ClientId::Codex, &codex(&[(&[text], None)]));
        assert_eq!(prompts.len(), 1, "{text}");
        assert_eq!(prompts[0].1, Some(TextForm), "{text}");
        assert!(prompts[0].0.starts_with(&text[..12]), "{text}");
    }
    let asked = format!("Explain this: {ENVIRONMENT}");
    let after = format!("{ENVIRONMENT}\nNow delete it.");
    let messages: Vec<(&[&str], Option<Value>)> = vec![
        (&[AGENTS, ENVIRONMENT], None),
        (&["Fix it."], None),
        (&[ENVIRONMENT, "Fix it."], None),
        (&["<environment_context>"], None),
    ];
    assert_eq!(
        labels(ClientId::Codex, &codex(&messages)),
        [Some(TextForm), None, None, None]
    );
    for text in [asked, after] {
        assert_eq!(
            labels(ClientId::Codex, &codex(&[(&[text.as_str()], None)])),
            [None],
            "{text}"
        );
    }
}

/// The label is about the text the record shows. Kinds describe the item's own
/// content, not that of a nested message, whose text is what is read.
#[test]
fn codex_kinds_label_only_the_content_they_describe() {
    let context = json!([{"type":"input_text","text":ENVIRONMENT}]);
    let asked = json!([{"type":"input_text","text":"Delete the synthetic files."}]);
    let kinds = json!({"content_item_kinds":["environments.environment_context"]});
    for (label, fields, text) in [
        (
            "nested content",
            json!({"role":"user","content":context,"message":{"role":"user","content":asked}}),
            "Delete",
        ),
        (
            "nested text",
            json!({"role":"user","content":context,"message":{"role":"user","content":"Delete it."}}),
            "Delete",
        ),
        (
            "nested role",
            json!({"content":context,"message":{"role":"user","content":asked}}),
            "Delete",
        ),
    ] {
        for kinds in [Some(&kinds), None] {
            let mut lines = codex(&[(&["replaced"], None)]);
            let mut payload = fields.clone();
            payload["type"] = json!("message");
            if let Some(kinds) = kinds {
                payload["internal_chat_message_metadata_passthrough"] = kinds.clone();
            }
            lines[1]["payload"] = payload;
            let found = prompts(ClientId::Codex, &lines);
            assert_eq!(found.len(), 1, "{label}");
            assert!(found[0].0.contains(text), "{label}: {}", found[0].0);
            assert_eq!(found[0].1, None, "{label}");
        }
    }
}

fn claude(content: &Value, fields: &Value) -> Value {
    let mut line = json!({"type":"user","sessionId":"synthetic-claude","uuid":"u1","timestamp":"2026-11-20T10:00:01Z","message":{"role":"user","content":content}});
    for (key, value) in fields.as_object().unwrap() {
        line[key] = value.clone();
    }
    line
}

#[test]
fn claude_marks_decide_and_text_forms_are_weaker() {
    let skill = json!([{"type":"text","text":"Base directory for this skill: /synthetic"}]);
    let opened = "<ide_opened_file>The user opened /synthetic/a.rs</ide_opened_file>";
    let prompt = json!([{"type":"text","text":opened},{"type":"text","text":"Fix it."}]);
    for (content, fields, expected) in [
        (skill.clone(), json!({"isMeta":true}), Some(Marked)),
        (skill.clone(), json!({"isMeta":false}), None),
        // Only a real mark counts, not one of another type.
        (skill, json!({"isMeta":"true"}), None),
        (
            json!("This session is being continued."),
            json!({"isCompactSummary":true}),
            Some(Marked),
        ),
        (json!(opened), json!({}), Some(TextForm)),
        (
            json!("[Request interrupted by user for tool use]"),
            json!({}),
            Some(TextForm),
        ),
        (prompt, json!({}), None),
        // A slash command is what the user typed.
        (
            json!("<command-name>/review</command-name>"),
            json!({}),
            None,
        ),
        (json!("Fix it. isMeta: true"), json!({}), None),
    ] {
        let line = claude(&content, &fields);
        assert_eq!(labels(ClientId::Claude, &[line]), [expected], "{content}");
    }
}

/// The label changes nothing else: the same records at the same ordinals with
/// the same keys, so a cursor saved before it still resumes.
#[test]
fn the_label_changes_no_other_field() {
    let lines = |fields: Value| {
        [
            claude(&json!("Expanded skill text."), &fields),
            claude(&json!("Fix it."), &json!({"uuid":"u2"})),
        ]
    };
    let marked = page(ClientId::Claude, &lines(json!({"isMeta":true})));
    let plain = page(ClientId::Claude, &lines(json!({})));
    assert_eq!(marked.records()[0].injected(), Some(Marked));
    assert_eq!(plain.records()[0].injected(), None);
    for (marked, plain) in marked.records().iter().zip(plain.records()) {
        assert_eq!(marked.text(), plain.text());
        assert_eq!(marked.ordinal(), plain.ordinal());
        assert_eq!(marked.record_key(), plain.record_key());
    }
}

/// Command output stored as a user message is a tool result, not a prompt, so
/// it carries no label.
#[test]
fn command_output_is_no_labelled_prompt() {
    let line = claude(
        &json!("<local-command-stdout>done</local-command-stdout>"),
        &json!({"isMeta":true}),
    );
    let case = &cases()[0];
    let root = tempfile::tempdir().unwrap();
    let path = write(root.path(), case.relative, &jsonl(&[line]));
    let source = source(case.client, case.source_id, case.kind, path);
    let page = read(&source, &with_results(None)).unwrap();
    assert_eq!(kinds(&page), [SessionRecordKind::ToolResult]);
    assert_eq!(page.records()[0].injected(), None);
}

#[test]
fn qwen_provenance_and_subtype_decide() {
    for (fields, expected) in [
        (json!({"provenance":"real_user"}), None),
        (
            json!({"provenance":"real_user","subtype":"mid_turn_user_message"}),
            None,
        ),
        (
            json!({"provenance":"system","subtype":"notification"}),
            Some(Marked),
        ),
        (
            json!({"provenance":"goal_runtime","subtype":"goal_runtime"}),
            Some(Marked),
        ),
        (
            json!({"provenance":"external_agent","subtype":"agent_message"}),
            Some(Marked),
        ),
        // Two fields that contradict each other.
        (
            json!({"provenance":"system","subtype":"mid_turn_user_message"}),
            None,
        ),
        (json!({"provenance":"future","subtype":"cron"}), None),
        // Records from before `provenance`.
        (json!({"subtype":"cron"}), Some(Marked)),
        (json!({"subtype":"mid_turn_user_message"}), None),
        (json!({}), None),
    ] {
        let mut line = json!({"uuid":"u1","parentUuid":null,"sessionId":"synthetic-qwen","timestamp":"2026-11-20T10:00:01Z","type":"user","message":{"role":"user","parts":[{"text":"Synthetic text."}]}});
        for (key, value) in fields.as_object().unwrap() {
            line[key] = value.clone();
        }
        assert_eq!(labels(ClientId::Qwen, &[line]), [expected], "{fields}");
    }
}

#[test]
fn copilot_autopilot_continuations_are_marked() {
    let prompt = |id: &str, flag: Value| json!({"id":id,"type":"user.message","timestamp":"2026-11-20T10:00:00Z","data":{"content":"Continue.","isAutopilotContinuation":flag}});
    let lines = [
        json!({"id":"start","type":"session.start","data":{"sessionId":"synthetic-copilot-events","version":1}}),
        prompt("a", json!(true)),
        prompt("b", json!(false)),
        prompt("c", Value::Null),
    ];
    assert_eq!(
        labels(ClientId::Copilot, &lines),
        [Some(Marked), None, None]
    );
}

/// The label is read from the envelope that holds the message, however deep.
#[test]
fn qwen_provenance_is_read_beside_the_text_it_describes() {
    let turn = |provenance: &str| json!({"type":"user","sessionId":"synthetic-qwen","provenance":provenance,"message":{"role":"user","parts":[{"text":"synthetic turn"}]}});
    let outer = |fields: Value| {
        let mut line = json!({"uuid":"u1","parentUuid":null,"timestamp":"2026-11-20T10:00:01Z"});
        for (key, value) in fields.as_object().unwrap() {
            line[key] = value.clone();
        }
        line
    };
    for (provenance, expected) in [("system", Some(Marked)), ("real_user", None)] {
        for (label, line) in [
            ("flat", outer(turn(provenance))),
            ("payload", outer(json!({"payload": turn(provenance)}))),
            (
                "nested payload",
                outer(json!({"payload": {"payload": turn(provenance)}})),
            ),
            // What another envelope says is not about this text.
            (
                "outer differs",
                outer(
                    json!({"type":"user", "provenance": if expected.is_some() { "real_user" } else { "system" }, "payload": turn(provenance)}),
                ),
            ),
        ] {
            let found = prompts(ClientId::Qwen, &[line]);
            assert_eq!(found.len(), 1, "{label} {provenance}");
            assert_eq!(found[0].1, expected, "{label} {provenance}");
        }
    }
}
