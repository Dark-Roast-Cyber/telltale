//! Pi (`@earendil-works/pi-coding-agent`) through its forwarding extension,
//! `scripts/hooks/pi-extension.mjs`, request-only like the OpenCode v2 pilot.
//!
//! Pi has no command hooks. Its extension API fires `tool_call` before every
//! tool executes, nested calls a tool makes included, and a handler that
//! returns `{block: true, reason}` or throws stops the call (Pi 1.7.0,
//! `packages/coding-agent/docs/extensions.md` and
//! `packages/agent/src/agent-loop.ts`). The extension wraps that event in
//! the request below and throws the reason of a deny.
//!
//! The correlation key is a random occurrence ID the extension makes for each
//! callback, not Pi's `toolCallId`: a top-level ID comes from the model
//! provider and is not promised unique across turns, and a reused key could
//! return an earlier call's recorded decision. No post-execution event is
//! forwarded, so every outcome stays unknown. Calls are evaluated as Pi sent
//! them, through the Pi tool table of `telltale-sources`
//! (`Adapter::client`). Synthetic shapes only; no capture yet.

use crate::ClientId;
use crate::hooks::harness::{Adapter, Home, HostRules, Install, NamelessBlock, Parsed};
use crate::hooks::runtime::{Context, Event, Response, ToolCall};
use crate::hooks::state::Verdict;
use serde::Deserialize;
use serde_json::{Value, json};

/// The `Context::harness` name of this adapter.
pub const NAME: &str = "pi";
/// The extension's request protocol.
pub const PROTOCOL: &str = "telltale.pi.v1";
/// Pi's pre-execution event.
pub const PRE_TOOL_USE: &str = "tool_call";

pub const ADAPTER: Adapter = Adapter {
    name: NAME,
    display_name: "Pi (request-only extension)",
    client: ClientId::Pi,
    pre_tool_use: &[PRE_TOOL_USE],
    event_keys: &["hook_event"],
    // The extension never prompts: an ask is rendered as a deny.
    can_ask: false,
    // `input` carries extension-sent text as well as the user's.
    can_grant: false,
    is_unique_call_id: |_| false,
    sender: |_| None,
    parse,
    render,
    no_opinion: "",
    looks_like_pre_tool_use: |bytes| {
        super::payload::names_event_as(bytes, "hook_event", PRE_TOOL_USE)
    },
    install: Install {
        usage: "  telltale hooks pi settings                       print Pi extension configuration notes",
        output: |_, _| {
            Err(
                "Pi uses a forwarding extension, not a shell command. See docs/hooks/harnesses/pi.md; `pi --no-extensions` and a Pi that cannot load the extension run without it.",
            )
        },
        user_home: ".pi/agent",
        user_config_override: None,
        user_files: &["extensions/telltale.js", "extensions/telltale.ts"],
        project_files: &[".pi/extensions/telltale.js", ".pi/extensions/telltale.ts"],
        system_files: &[],
        managed_files: &[],
        hook_table: "hooks",
        plugin_wrapper: Some(extension_wrapper),
    },
    // The extension takes its failure policy on any non-zero exit.
    nameless_block: NamelessBlock::Exit(1),
    // Pi reads its settings and extensions from `PI_CODING_AGENT_DIR` when set
    // (Pi 1.7.0 `src/config.ts`). The same names as the static rules.
    home: Some(Home {
        variable: "PI_CODING_AGENT_DIR",
        hook_files: r#"[\\/]+(?:extensions{{NAME_END}}|settings\.json)"#,
    }),
    rules: HostRules::Document(
        "pi-self-protection.yaml",
        include_str!("../rules/pi-self-protection.yaml"),
    ),
    launchers: &["pi"],
    packages: &[
        "@earendil-works/pi-coding-agent",
        "@mariozechner/pi-coding-agent",
    ],
    harness_protections: &[
        "the forwarding extension denies a tool call when the hook is unavailable, only where its own options say mode: enforce and leave onError at deny; Pi blocks a call whose tool_call handler returns a block or throws",
    ],
};

fn extension_wrapper(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("import { createExtension } from ") && line.contains("pi-extension.mjs")
    }) && text.lines().any(|line| {
        line.trim_start()
            .starts_with("export default createExtension(")
    })
}

#[derive(Deserialize)]
struct Request {
    protocol: String,
    hook_event: String,
    occurrence: String,
    cwd: String,
    session_id: String,
    event: Native,
}

/// Pi's `ToolCallEvent`, as the extension received it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Native {
    #[serde(rename = "type")]
    kind: String,
    tool_name: String,
    tool_call_id: String,
    #[serde(default, deserialize_with = "super::payload::present")]
    input: Option<Value>,
}

pub fn parse(bytes: &[u8]) -> Parsed {
    let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
        return Parsed::Invalid("payload_invalid_json");
    };
    if request.protocol != PROTOCOL
        || request.hook_event != PRE_TOOL_USE
        || request.event.kind != PRE_TOOL_USE
    {
        return Parsed::Invalid("payload_invalid_protocol");
    }
    let native = request.event;
    let input = match native.input {
        Some(input @ Value::Object(_)) => input,
        _ => {
            return Parsed::Unusable {
                hook_event: request.hook_event,
                code: "payload_missing_field",
            };
        }
    };
    if request.occurrence.is_empty()
        || request.session_id.is_empty()
        || native.tool_call_id.is_empty()
        || native.tool_name.trim().is_empty()
    {
        return Parsed::Unusable {
            hook_event: request.hook_event,
            code: "payload_missing_field",
        };
    }
    Parsed::Event(
        Context {
            harness: NAME,
            hook_event: request.hook_event,
            session_id: request.session_id,
            agent_id: None,
            agent_type: None,
            prompt_id: None,
            permission_mode: None,
            cwd: Some(request.cwd).filter(|cwd| !cwd.is_empty()),
            can_ask: false,
            can_grant: false,
        },
        Event::ToolRequested(ToolCall {
            tool_use_id: Some(request.occurrence),
            tool_name: native.tool_name,
            input,
        }),
    )
}

fn render(event: &str, response: &Response) -> Option<Value> {
    if event == PRE_TOOL_USE
        && let Response::Decision(decision) = response
        && decision.verdict() == Verdict::Deny
    {
        Some(json!({"decision": "deny", "reason": decision.reason()}))
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
