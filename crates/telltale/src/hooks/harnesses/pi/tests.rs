use super::*;
use crate::hooks::harness::Harness;

fn request() -> Value {
    json!({
        "protocol": PROTOCOL, "hook_event": "tool_call",
        "occurrence": "tth-occ-1", "cwd": "/synthetic/work",
        "session_id": "synthetic-session",
        "event": {"type": "tool_call", "toolName": "bash", "toolCallId": "call_1",
                  "input": {"command": "ls"}}
    })
}

fn parsed(payload: &Value) -> Parsed {
    parse(payload.to_string().as_bytes())
}

#[test]
fn a_tool_call_keeps_its_native_shape_and_takes_the_occurrence_as_key() {
    let mut payload = request();
    payload["event"]["parentToolCallId"] = json!("call_0");
    payload["event"]["toolCallId"] = json!("call_0/1");
    let Parsed::Event(ctx, Event::ToolRequested(call)) = parsed(&payload) else {
        panic!("not a tool call");
    };
    assert_eq!(ctx.harness, "pi");
    assert_eq!(ctx.session_id, "synthetic-session");
    assert_eq!(ctx.cwd.as_deref(), Some("/synthetic/work"));
    assert!(!ctx.can_ask && !ctx.can_grant);
    assert_eq!(call.tool_use_id.as_deref(), Some("tth-occ-1"));
    assert_eq!(call.tool_name, "bash");
    assert_eq!(call.input, json!({"command": "ls"}));
}

#[test]
fn missing_fields_are_unusable_and_other_shapes_invalid() {
    for (field, value) in [
        ("/occurrence", json!("")),
        ("/session_id", json!("")),
        ("/event/toolCallId", json!("")),
        ("/event/toolName", json!(" ")),
        ("/event/input", json!(null)),
        ("/event/input", json!("ls")),
    ] {
        let mut payload = request();
        *payload.pointer_mut(field).unwrap() = value;
        assert!(
            matches!(
                parsed(&payload),
                Parsed::Unusable { ref hook_event, code: "payload_missing_field" }
                    if hook_event == "tool_call"
            ),
            "{field}"
        );
    }
    let mut payload = request();
    payload["event"].as_object_mut().unwrap().remove("input");
    assert!(matches!(parsed(&payload), Parsed::Unusable { .. }));

    for (field, value) in [
        ("/protocol", json!("telltale.opencode-v2.v1")),
        ("/hook_event", json!("tool_result")),
        ("/event/type", json!("tool_result")),
    ] {
        let mut payload = request();
        *payload.pointer_mut(field).unwrap() = value;
        assert!(
            matches!(
                parsed(&payload),
                Parsed::Invalid("payload_invalid_protocol")
            ),
            "{field}"
        );
    }
    assert!(matches!(
        parse(b"not json"),
        Parsed::Invalid("payload_invalid_json")
    ));
}

#[test]
fn only_a_pre_execution_deny_is_rendered() {
    let harness = Harness::Pi;
    let deny = harness.render_verdict(
        crate::hooks::config::OnError::Deny,
        "synthetic cause",
        crate::hooks::config::AskRoute::Human,
    );
    let deny = deny.expect("a deny is rendered");
    assert_eq!(deny["decision"], "deny");
    assert!(deny["reason"].as_str().unwrap().contains("synthetic cause"));
    // Pi never prompts, so an ask becomes a deny.
    let ask = harness.render_verdict(
        crate::hooks::config::OnError::Ask,
        "synthetic cause",
        crate::hooks::config::AskRoute::Human,
    );
    assert_eq!(ask.unwrap()["decision"], "deny");
    assert_eq!(
        harness.render_verdict(
            crate::hooks::config::OnError::Allow,
            "x",
            crate::hooks::config::AskRoute::Human
        ),
        None
    );
    assert_eq!(
        render("tool_result", &Response::AdditionalContext("x".into())),
        None
    );
}

#[test]
fn an_unreadable_payload_names_the_pre_execution_event() {
    assert!(harness_looks(
        br#"{"protocol":"telltale.pi.v1","hook_event":"tool_call","event":{"#
    ));
    assert!(!harness_looks(
        br#"{"protocol":"telltale.pi.v1","hook_event":"tool_result","#
    ));
}

fn harness_looks(bytes: &[u8]) -> bool {
    Harness::Pi.looks_like_pre_tool_use(bytes)
}

#[test]
fn the_documented_wrapper_is_recognized() {
    let wrapper = "import { createExtension } from \"/opt/telltale/pi-extension.mjs\"\n\
                   export default createExtension({ executable: \"/opt/telltale/telltale\" })\n";
    assert!(extension_wrapper(wrapper));
    assert!(!extension_wrapper("export default function (pi) {}\n"));
}
