use super::*;
use crate::hooks::config::{AskRoute, OnError};
use crate::hooks::harness::Harness;

const EMAIL: &str = "person@example.invalid";

fn payload(event: &str, fields: Value) -> Value {
    let mut payload = json!({
        "conversation_id": "conv", "generation_id": "gen", "model": "m",
        "session_id": "conv", "hook_event_name": event,
        "cursor_version": "2026.08.04", "workspace_roots": ["/synthetic/root"],
        "user_email": EMAIL, "transcript_path": null,
    });
    let fields = fields.as_object().unwrap().clone();
    payload.as_object_mut().unwrap().extend(fields);
    payload
}

fn shell(event: &str, extra: Value) -> Value {
    let mut fields = json!({
        "tool_name": "Shell", "tool_input": {"command": "ls", "cwd": "/w"},
        "tool_use_id": "u1",
    });
    let extra = extra.as_object().unwrap().clone();
    fields.as_object_mut().unwrap().extend(extra);
    payload(event, fields)
}

fn event(payload: &Value) -> (Context, Event) {
    match parse(payload.to_string().as_bytes()) {
        Parsed::Event(ctx, event) => (ctx, event),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_tool_call_keeps_its_native_shape_and_never_the_email() {
    let (ctx, request) = event(&shell("preToolUse", json!({"cwd": "/w"})));
    assert_eq!((ctx.harness, ctx.session_id.as_str()), ("cursor", "conv"));
    assert_eq!(ctx.prompt_id.as_deref(), Some("gen"));
    assert_eq!(ctx.cwd.as_deref(), Some("/w"));
    assert!(!ctx.can_ask && !ctx.can_grant);
    let Event::ToolRequested(call) = &request else {
        panic!("{request:?}");
    };
    assert_eq!(call.tool_name, "Shell");
    assert_eq!(call.tool_use_id.as_deref(), Some("u1"));
    assert_eq!(call.input, json!({"command": "ls", "cwd": "/w"}));
    assert!(!format!("{ctx:?} {request:?}").contains(EMAIL));
    // Without a directory of its own, the call ran in the workspace.
    let (ctx, _) = event(&shell("preToolUse", json!({})));
    assert_eq!(ctx.cwd.as_deref(), Some("/synthetic/root"));
}

#[test]
fn outcomes_say_whether_the_call_ran() {
    let post = json!({"tool_output": "{\"output\":\"x\"}", "duration": 12.6});
    let (_, finished) = event(&shell("postToolUse", post));
    let Event::ToolFinished {
        completion: Completion::Completed,
        result_text,
        duration_ms,
        ..
    } = finished
    else {
        panic!("{finished:?}");
    };
    assert_eq!(
        (result_text.as_str(), duration_ms),
        ("{\"output\":\"x\"}", Some(13))
    );

    let failure = |failure_type: &str, is_interrupt: bool| {
        let fields = json!({
            "error_message": "why", "failure_type": failure_type,
            "is_interrupt": is_interrupt, "duration": 0,
        });
        event(&shell("postToolUseFailure", fields)).1
    };
    let denied = failure("permission_denied", false);
    assert!(
        matches!(&denied, Event::BatchSettled(calls) if calls[0].tool_use_id == "u1"),
        "{denied:?}"
    );
    for (interrupt, expected) in [(false, Completion::Failed), (true, Completion::Interrupted)] {
        let event = failure("error", interrupt);
        assert!(
            matches!(&event, Event::ToolFinished { completion, .. } if *completion == expected),
            "{event:?}"
        );
    }
}

#[test]
fn a_call_without_what_it_needs_is_unusable() {
    for field in ["tool_name", "tool_input"] {
        let mut call = shell("preToolUse", json!({}));
        call.as_object_mut().unwrap().remove(field);
        assert!(
            matches!(
                parse(call.to_string().as_bytes()),
                Parsed::Unusable { ref hook_event, code: MISSING } if hook_event == PRE_TOOL_USE
            ),
            "{field}"
        );
    }
    let mut call = shell("preToolUse", json!({}));
    call["conversation_id"] = json!("");
    assert!(matches!(
        parse(call.to_string().as_bytes()),
        Parsed::Unusable { .. }
    ));
    assert!(matches!(
        parse(b"not json"),
        Parsed::Invalid("payload_invalid_json")
    ));
    // Prompts reach no evaluation: nothing says a person typed them.
    let prompt = payload("beforeSubmitPrompt", json!({"prompt": "x"}));
    assert!(matches!(event(&prompt).1, Event::Other));
}

#[test]
fn an_ask_is_a_deny_in_cursors_own_form() {
    for policy in [OnError::Ask, OnError::Deny] {
        let output = Harness::Cursor
            .render_verdict(policy, "why", AskRoute::Human)
            .unwrap();
        assert_eq!(output["permission"], "deny");
        for message in ["user_message", "agent_message"] {
            assert!(output[message].as_str().unwrap().contains("why"));
        }
    }
    let context = Response::AdditionalContext("told".into());
    assert_eq!(
        render("postToolUse", &context),
        Some(json!({"additional_context": "told"}))
    );
    assert_eq!(render(PRE_TOOL_USE, &context), None);
}

/// Cursor writes the tool input before the event name, so a payload cut short
/// in a huge input is told by its tool and the absence of an outcome.
#[test]
fn a_payload_cut_short_is_still_a_tool_call() {
    let head = r#"{"conversation_id":"c","generation_id":"g","tool_name":"Shell","tool_input":{"#;
    let long = "x".repeat(100 * 1024);
    let cut = format!("{head}\"hook_event_name\":\"stop\",\"command\":\"{long}");
    assert!(looks_like_pre_tool_use(cut.as_bytes()));
    let named = format!("{head}}},\"hook_event_name\":\"postToolUse\",");
    assert!(!looks_like_pre_tool_use(named.as_bytes()));
    for output in [&long, "x\",\"dur"] {
        let finished = format!("{head}}},\"tool_output\":\"{output}");
        assert!(!looks_like_pre_tool_use(finished.as_bytes()));
    }
    assert!(!looks_like_pre_tool_use(
        br#"{"conversation_id":"c","status":"completed"#
    ));
}

#[test]
fn only_the_top_level_makes_a_payload_cursors() {
    let whole = shell("preToolUse", json!({}));
    assert!(is_cursor_payload(whole.to_string().as_bytes()));
    for bytes in [
        &br#"{"conversation_id":"c","generation_id":"g","tool_input":{},"hook_event_name":"stop","x"#[..],
        br#"{"cursor_version":"1","hook_event_name":"preToolUse"}"#,
    ] {
        assert!(is_cursor_payload(bytes));
    }
    for bytes in [
        &br#"{"tool_input":{"cursor_version":"1","conversation_id":"c","generation_id":"g"}}"#[..],
        br#"{"cursor_version":null,"conversation_id":"c","hook_event_name":"stop"}"#,
        br#"{"cursor_version":"1","tool_input":{"hook_event_name":"preToolUse"}}"#,
        br#"{"tool_input":{"command":"\"cursor_version\":\"1\""},"session_id":"s"}"#,
        br#"[{"cursor_version":"1"}]"#,
        b"",
    ] {
        assert!(
            !is_cursor_payload(bytes),
            "{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn the_hook_file_names_three_events_and_fails_closed_only_on_request() {
    let open = hooks_file("telltale hooks cursor hook", false);
    let events: Vec<_> = open["hooks"].as_object().unwrap().keys().collect();
    assert_eq!(events, ["postToolUse", "postToolUseFailure", "preToolUse"]);
    assert_eq!(open["version"], 1);
    assert!(!open.to_string().contains("failClosed"));
    let closed = hooks_file("x", true);
    assert_eq!(closed["hooks"]["preToolUse"][0]["failClosed"], true);
    assert!(
        closed["hooks"]["postToolUse"][0]
            .get("failClosed")
            .is_none()
    );
}

/// A payload that names no event, or one as Claude Code spells it, is never
/// Cursor's: whatever its order, and wherever it is cut short.
#[test]
fn a_payload_with_claude_codes_event_name_is_never_cursors() {
    let parts = [
        r#""session_id":"s","cwd":"/w""#,
        r#""hook_event_name":"PreToolUse""#,
        r#""tool_name":"Bash","tool_input":{"command":"ls","hook_event_name":"preToolUse"},"tool_use_id":"toolu_1""#,
    ];
    for marker in [
        r#""cursor_version":"1""#,
        r#""conversation_id":"c","generation_id":"g""#,
        r#""cursor_version":"1","conversation_id":"c","generation_id":"g""#,
    ] {
        let all = [parts[0], parts[1], parts[2], marker];
        for order in 0..256usize {
            let order = [order & 3, order >> 2 & 3, order >> 4 & 3, order >> 6];
            if (0..4).any(|part| !order.contains(&part)) {
                continue;
            }
            let text = format!("{{{}}}", order.map(|part| all[part]).join(","));
            for cut in 0..=text.len() {
                let cut = &text.as_bytes()[..cut];
                assert!(!is_cursor_payload(cut), "{}", String::from_utf8_lossy(cut));
            }
            let own = text.replace(r#""PreToolUse""#, r#""preToolUse""#);
            assert!(is_cursor_payload(own.as_bytes()), "{own}");
            let other = text.replace("PreToolUse", "PostToolUse");
            assert!(!is_cursor_payload(other.as_bytes()), "{other}");
        }
    }
    for event in ["null", "1", r#""""#, r#""\u0050reToolUse""#] {
        let text = format!(r#"{{"cursor_version":"1","hook_event_name":{event}}}"#);
        assert!(!is_cursor_payload(text.as_bytes()), "{text}");
    }
    let twice =
        br#"{"cursor_version":"1","hook_event_name":"preToolUse","hook_event_name":"PreToolUse"}"#;
    assert!(!is_cursor_payload(twice));
}
