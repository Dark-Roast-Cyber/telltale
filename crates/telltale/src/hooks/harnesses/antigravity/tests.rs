use super::*;
use crate::hooks::config::{AskRoute, OnError};
use crate::hooks::harness::Harness;

const ROOT: &str = "00000000-0000-4000-8000-000000000001";
const CHILD: &str = "00000000-0000-4000-8000-000000000002";

fn payload(event: &str) -> Value {
    json!({
        "toolCall": {"id": "call_1", "name": "run_command",
                     "args": {"CommandLine": "ls", "WaitMsBeforeAsync": 5000}},
        "stepIdx": 3, "hookEventName": event, "cwd": "/synthetic/work",
        "conversationId": ROOT, "rootConversationId": ROOT,
        "modelName": "synthetic-model", "unknownField": {"a": 1}
    })
}

fn parsed(payload: &Value) -> Parsed {
    parse(payload.to_string().as_bytes())
}

fn requested(payload: &Value) -> (Context, ToolCall) {
    match parsed(payload) {
        Parsed::Event(ctx, Event::ToolRequested(call)) => (ctx, call),
        other => panic!("not a tool call: {other:?}"),
    }
}

#[test]
fn a_tool_call_keeps_its_native_shape() {
    let (ctx, call) = requested(&payload(PRE_TOOL_USE));
    assert_eq!(ctx.harness, "antigravity");
    assert_eq!(ctx.session_id, ROOT);
    assert_eq!(ctx.agent_id, None);
    assert_eq!(ctx.cwd.as_deref(), Some("/synthetic/work"));
    assert!(!ctx.can_ask && !ctx.can_grant);
    assert_eq!(call.tool_name, "run_command");
    assert_eq!(
        call.input,
        json!({"CommandLine": "ls", "WaitMsBeforeAsync": 5000})
    );
    // An empty cwd is a conversation without a workspace.
    let mut no_workspace = payload(PRE_TOOL_USE);
    no_workspace["cwd"] = json!("");
    assert_eq!(requested(&no_workspace).0.cwd, None);
}

/// A subagent's conversation belongs to its root's session, and the same call
/// ID in two conversations is two calls.
#[test]
fn a_subagent_is_an_agent_of_the_root_conversation() {
    let mut child = payload(PRE_TOOL_USE);
    child["conversationId"] = json!(CHILD);
    let (ctx, call) = requested(&child);
    assert_eq!(ctx.session_id, ROOT);
    assert_eq!(ctx.agent_id.as_deref(), Some(CHILD));
    let (_, root_call) = requested(&payload(PRE_TOOL_USE));
    assert_ne!(call.tool_use_id, root_call.tool_use_id);
    // Before CLI 1.5.22 no root is named: the conversation is the session.
    for root in [None, Some("")] {
        let mut old = child.clone();
        match root {
            None => drop(old.as_object_mut().unwrap().remove("rootConversationId")),
            Some(root) => old["rootConversationId"] = json!(root),
        }
        let (ctx, _) = requested(&old);
        assert_eq!((ctx.session_id.as_str(), ctx.agent_id), (CHILD, None));
    }
}

#[test]
fn both_events_of_a_call_have_one_key() {
    let mut pre = payload(PRE_TOOL_USE);
    let mut post = payload("PostToolUse");
    let key = |post: &Value| match parsed(post) {
        Parsed::Event(_, Event::ToolFinished { call, .. }) => call.tool_use_id,
        other => panic!("{other:?}"),
    };
    assert_eq!(requested(&pre).1.tool_use_id, key(&post));
    assert!(requested(&pre).1.tool_use_id.unwrap().ends_with(":call_1"));
    for id in [Value::Null, json!("")] {
        pre["toolCall"]["id"] = id.clone();
        post["toolCall"]["id"] = id;
        let synthetic = requested(&pre).1.tool_use_id;
        assert!(synthetic.is_some());
        assert_eq!(synthetic, key(&post));
    }
}

#[test]
fn a_result_failed_only_where_an_error_is_reported() {
    for (error, expected) in [
        (Value::Null, Completion::Completed),
        (json!(""), Completion::Completed),
        (json!("synthetic failure"), Completion::Failed),
    ] {
        let mut post = payload("PostToolUse");
        post["result"] = json!("Command exited with code 1.\n");
        post["error"] = error;
        let Parsed::Event(
            _,
            Event::ToolFinished {
                completion,
                result_text,
                ..
            },
        ) = parsed(&post)
        else {
            panic!("not a result");
        };
        assert_eq!(completion, expected);
        assert_eq!(result_text, "Command exited with code 1.\n");
    }
}

#[test]
fn a_turn_settles_only_when_nothing_is_still_running() {
    let mut stop = payload("Stop");
    stop.as_object_mut().unwrap().remove("toolCall");
    for (idle, settles) in [
        (json!(true), true),
        (json!(false), false),
        (Value::Null, false),
    ] {
        stop["fullyIdle"] = idle;
        match parsed(&stop) {
            Parsed::Event(_, Event::TurnSettled) => assert!(settles),
            Parsed::Event(_, Event::Other) => assert!(!settles),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_tool_call_without_its_parts_is_unusable() {
    for (at, key) in [
        ("", "toolCall"),
        ("/toolCall", "name"),
        ("/toolCall", "args"),
    ] {
        let mut broken = payload(PRE_TOOL_USE);
        let object = broken.pointer_mut(at).unwrap().as_object_mut().unwrap();
        object.remove(key);
        assert!(
            matches!(
                parsed(&broken),
                Parsed::Unusable { ref hook_event, code: "payload_missing_field" }
                    if hook_event == PRE_TOOL_USE
            ),
            "{key}"
        );
    }
    let mut nameless = payload(PRE_TOOL_USE);
    nameless["conversationId"] = json!("");
    assert!(matches!(parsed(&nameless), Parsed::Unusable { .. }));
    // Before CLI 1.5.4 no event is named: not a payload this adapter reads.
    let mut old = payload(PRE_TOOL_USE);
    old.as_object_mut().unwrap().remove("hookEventName");
    assert!(matches!(
        parsed(&old),
        Parsed::Invalid("payload_invalid_json")
    ));
}

#[test]
fn only_a_pre_execution_deny_is_ever_rendered() {
    for verdict in [Verdict::Ask, Verdict::Deny] {
        for can_ask in [false, true] {
            let response = Response::decision(can_ask, verdict, "why".into());
            let out = render(PRE_TOOL_USE, &response).unwrap();
            assert_eq!(out["decision"], "deny");
            assert_eq!(out.as_object().unwrap().len(), 2);
        }
    }
    let blank = Response::decision(CAN_ASK, Verdict::Deny, " ".into());
    assert_eq!(
        render(PRE_TOOL_USE, &blank).unwrap()["reason"],
        FALLBACK_REASON
    );
    let allow = Response::decision(CAN_ASK, Verdict::Allow, "x".into());
    assert_eq!(render(PRE_TOOL_USE, &allow), None);
    let deny = Response::decision(CAN_ASK, Verdict::Deny, "x".into());
    for event in ["PostToolUse", "Stop", "SessionStart", "PreInvocation"] {
        assert_eq!(render(event, &deny), None, "{event}");
        assert_eq!(
            render(event, &Response::AdditionalContext("x".into())),
            None,
            "{event}"
        );
    }
    let failure = Harness::Antigravity.render_verdict(OnError::Ask, "cause", AskRoute::Human);
    assert_eq!(failure.unwrap()["decision"], "deny");
}

/// Recorded payloads name the event before the call, so a call cut inside its
/// arguments is still known for one. The documented order is the other way round.
#[test]
fn a_cut_payload_names_its_event_only_when_it_got_that_far() {
    let looks = |bytes: &[u8]| Harness::Antigravity.looks_like_pre_tool_use(bytes);
    let recorded = br#"{"hookEventName":"PreToolUse","toolCall":{"args":{"CommandLine":"l"#;
    assert!(looks(recorded));
    let whole = br#"{"toolCall":{"id":"c","args":{}},"hookEventName":"PreToolUse","cwd":"#;
    assert!(looks(whole));
    let cut = br#"{"toolCall":{"id":"c","args":{"CommandLine":"l"#;
    assert!(!looks(cut));
    assert!(!crate::hooks::harness::names_event(cut));
}

#[test]
fn hooks_file_is_one_named_entry_in_the_native_shape() {
    let doc = hooks_file("x");
    assert_eq!(doc.as_object().unwrap().len(), 1);
    let entry = doc[HOOK_NAME].as_object().unwrap();
    assert_eq!(entry.len(), 3);
    for event in ["PreToolUse", "PostToolUse"] {
        assert_eq!(entry[event][0]["matcher"], "");
        assert_eq!(entry[event][0]["hooks"][0]["command"], "x");
    }
    // `Stop` lists its handlers without a group.
    assert_eq!(entry["Stop"][0]["command"], "x");
    assert!(install_output("x", true).is_err());
}

/// The version floor is the one thing an operator has to act on.
#[test]
fn install_notes_open_with_the_limits_that_decide_whether_to_install() {
    let head: String = INSTALL_NOTES.lines().take(5).collect();
    assert!(
        head.contains("unverified") && head.contains("1.5.27"),
        "{head}"
    );
}

/// An MCP call is evaluated as the tool it reaches, and both of its events are one
/// call, with or without an ID.
#[test]
fn a_wrapped_mcp_call_is_the_tool_it_reaches() {
    for id in [json!("call_1"), Value::Null] {
        let of = |event: &str| {
            let mut payload = payload(event);
            payload["toolCall"] = json!({"id": id, "name": "call_mcp_tool", "args": {
                "ServerName": "srv", "ToolName": "run", "Arguments": {"command": "ls"}}});
            payload
        };
        let (_, call) = requested(&of(PRE_TOOL_USE));
        assert_eq!(call.tool_name, "mcp_srv_run");
        assert_eq!(call.input, json!({"command": "ls"}));
        let Parsed::Event(_, Event::ToolFinished { call: post, .. }) = parsed(&of("PostToolUse"))
        else {
            panic!("not a result");
        };
        assert_eq!(call.tool_use_id, post.tool_use_id);
    }
}
