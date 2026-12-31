//! Cursor adapter (experimental): the desktop app and the `cursor-agent` CLI,
//! which read the same `hooks.json`. Native hook stdin payload -> runtime
//! event, and runtime response -> native hook stdout.
//!
//! Contract evidence: the code of `cursor-agent` 2026.08.04-aaa8809 and the
//! vendor's hook reference (docs/hooks/harnesses/cursor.md). Nothing here was
//! captured from a running Cursor, and the desktop app was not inspected.
//!
//! Cursor writes the event-specific fields first, `tool_input` among them, and
//! `hook_event_name` and `cursor_version` after them, so a payload cut short in
//! its tool input names no event. `conversation_id` and `generation_id` come
//! before the tool fields on every tool event.
//!
//! The payload also carries the account's `user_email`. It is never read, so
//! no record can hold it.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::ClientId;
use crate::hooks::harness::{
    Adapter, HostRules, Install, InstallOutput, MachineInstallFile, NamelessBlock, Parsed,
};
use crate::hooks::harnesses::payload::{self, top_level_members};
use crate::hooks::runtime::{Completion, Context, Event, Response, SettledCall, ToolCall};
use crate::hooks::state::Verdict;

pub const HARNESS: &str = "cursor";
/// The top-level payload key that names the hook event.
pub const EVENT_KEY: &str = "hook_event_name";
/// The pre-execution hook event: the only enforcement point registered.
pub const PRE_TOOL_USE: &str = "preToolUse";
/// Cursor accepts `ask` on this event and runs the call, so an ask is a deny.
pub const CAN_ASK: bool = false;
/// Whether a prompt event can hold text a model wrote is not known.
pub const CAN_GRANT: bool = false;

#[derive(Debug, Deserialize)]
struct HookInput {
    hook_event_name: String,
    /// The same value as `session_id`, and the name of the transcript's file.
    conversation_id: String,
    #[serde(default)]
    generation_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    workspace_roots: Option<Vec<String>>,
    #[serde(default)]
    tool_name: Option<String>,
    /// `None` only when the key is absent (`null` is an input).
    #[serde(default, deserialize_with = "payload::present")]
    tool_input: Option<Value>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    tool_output: Option<Value>,
    /// Milliseconds, with a fraction.
    #[serde(default)]
    duration: Option<f64>,
    #[serde(default)]
    error_message: Option<String>,
    #[serde(default)]
    failure_type: Option<String>,
    #[serde(default)]
    is_interrupt: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

const MISSING: &str = "payload_missing_field";

/// Whether a payload handed to the Claude Code entry point is Cursor's, which
/// also runs the hooks in Claude Code's settings files, with its own payloads.
/// It is when it names its event as Cursor does, in camelCase, and has
/// `cursor_version`, or both IDs where it was cut short before that.
///
/// The event decides, not the fields: Claude Code ignores a deny in Cursor's
/// form, so a payload that names an event in Claude Code's spelling stays with
/// Claude Code's adapter whatever else it has. So does one cut short before it
/// names any, whose block is an exit status that both harnesses take. Cursor
/// writes the event after the tool input, so the whole top level is read; what
/// is nested is the agent's and does not count.
pub fn is_cursor_payload(bytes: &[u8]) -> bool {
    let (mut event, mut version) = (false, false);
    let (mut conversation, mut generation) = (false, false);
    for (key, value) in top_level_members(bytes) {
        let named = value.is_some_and(|value| !value.is_empty());
        match key {
            b"hook_event_name" => {
                let first = value.and_then(<[u8]>::first);
                if !first.is_some_and(u8::is_ascii_lowercase) {
                    return false;
                }
                event = true;
            }
            b"cursor_version" => version |= named,
            b"conversation_id" => conversation |= named,
            b"generation_id" => generation |= named,
            _ => {}
        }
    }
    event && (version || conversation && generation)
}

/// Whether an unparseable payload is a pre-execution event. One cut short
/// before its event name counts when it holds a tool and no outcome: Cursor
/// ignores a verdict on a post event, and a missed one lets the call run.
fn looks_like_pre_tool_use(bytes: &[u8]) -> bool {
    let (mut tool, mut outcome) = (false, false);
    for (key, value) in top_level_members(bytes) {
        match key {
            b"hook_event_name" => {
                if let Some(event) = value {
                    return event == PRE_TOOL_USE.as_bytes();
                }
            }
            b"tool_name" => tool = true,
            b"tool_output" | b"error_message" => outcome = true,
            _ => {}
        }
    }
    tool && !outcome
}

fn tool_call(input: &HookInput) -> Option<ToolCall> {
    Some(ToolCall {
        tool_use_id: input.tool_use_id.clone().filter(|id| !id.is_empty()),
        tool_name: input.tool_name.clone().filter(|name| !name.is_empty())?,
        input: input.tool_input.clone().unwrap_or(Value::Null),
    })
}

/// The runtime event, or `None` when a field it needs is missing.
fn to_event(input: &HookInput) -> Option<Event> {
    Some(match input.hook_event_name.as_str() {
        // Evaluated by its tool input, so a call without the key is unusable
        // rather than an empty call.
        PRE_TOOL_USE => {
            input.tool_input.as_ref()?;
            Event::ToolRequested(tool_call(input)?)
        }
        "postToolUse" => Event::ToolFinished {
            call: tool_call(input)?,
            completion: Completion::Completed,
            result_text: input
                .tool_output
                .as_ref()
                .map(payload::tool_response_text)
                .unwrap_or_default(),
            duration_ms: duration_ms(input),
        },
        // A hook's deny, this one's included, or the approval prompt stopped
        // the call: it did not run, so it settles like a one-call batch.
        "postToolUseFailure" if input.failure_type.as_deref() == Some("permission_denied") => {
            let call = tool_call(input)?;
            Event::BatchSettled(vec![SettledCall {
                tool_use_id: call.tool_use_id?,
                tool_name: call.tool_name,
                result_text: input.error_message.clone().unwrap_or_default(),
            }])
        }
        "postToolUseFailure" => Event::ToolFinished {
            call: tool_call(input)?,
            completion: if input.is_interrupt == Some(true) {
                Completion::Interrupted
            } else {
                Completion::Failed
            },
            result_text: input.error_message.clone().unwrap_or_default(),
            duration_ms: duration_ms(input),
        },
        "sessionStart" => Event::SessionStart { source: None },
        "sessionEnd" => Event::SessionEnd {
            reason: input.reason.clone(),
        },
        // Not registered here, but Cursor raises them for imported hooks.
        _ => Event::Other,
    })
}

fn duration_ms(input: &HookInput) -> Option<u64> {
    input
        .duration
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .map(|ms| ms.round() as u64)
}

pub fn parse(bytes: &[u8]) -> Parsed {
    let Ok(input) = serde_json::from_slice::<HookInput>(bytes) else {
        return Parsed::Invalid("payload_invalid_json");
    };
    let event = to_event(&input).filter(|_| !input.conversation_id.is_empty());
    let Some(event) = event else {
        return Parsed::Unusable {
            hook_event: input.hook_event_name,
            code: MISSING,
        };
    };
    let cwd = input
        .cwd
        .or_else(|| input.workspace_roots?.into_iter().next())
        .filter(|cwd| !cwd.is_empty());
    let ctx = Context {
        harness: HARNESS,
        hook_event: input.hook_event_name,
        session_id: input.conversation_id,
        agent_id: None,
        agent_type: None,
        prompt_id: input.generation_id.filter(|id| !id.is_empty()),
        permission_mode: None,
        cwd,
        can_ask: CAN_ASK,
        can_grant: CAN_GRANT,
    };
    Parsed::Event(ctx, event)
}

/// Native stdout for a response, or `None` for no opinion, which the driver
/// prints as [`Adapter::no_opinion`]. `allow` is never emitted. Cursor shows
/// `user_message` to the person and gives `agent_message` to the model.
fn render(hook_event: &str, response: &Response) -> Option<Value> {
    match response {
        Response::Decision(decision) if hook_event == PRE_TOOL_USE => match decision.verdict() {
            Verdict::Allow => None,
            // An ask never gets here (`CAN_ASK`); Cursor would run the call.
            Verdict::Ask | Verdict::Deny => Some(json!({
                "permission": "deny",
                "user_message": decision.reason(),
                "agent_message": decision.reason(),
            })),
        },
        Response::AdditionalContext(context) | Response::Notice { context, .. }
            if matches!(hook_event, "postToolUse" | "postToolUseFailure") =>
        {
            Some(json!({"additional_context": context}))
        }
        _ => None,
    }
}

/// Seconds; Cursor's own default is 60. Above the worst case of an
/// evaluation, because a timeout lets the call run without `failClosed`.
const TIMEOUT_SECS: u64 = 60;

/// The complete `hooks.json` (`version: 1`). Cursor rejects the whole file for
/// one event name it does not know, so only the three needed are named.
/// `beforeShellExecution` and `beforeMCPExecution` would be a second decision
/// for the same call, and carry no call ID.
fn hooks_file(command: &str, fail_closed: bool) -> Value {
    let mut pre = json!({"command": command, "timeout": TIMEOUT_SECS});
    if fail_closed {
        pre["failClosed"] = json!(true);
    }
    let post = json!([{"command": command, "timeout": TIMEOUT_SECS}]);
    json!({
        "version": 1,
        "hooks": {
            "preToolUse": [pre],
            "postToolUse": post,
            "postToolUseFailure": post,
        }
    })
}

const INSTALL_NOTE: &str = "telltale hooks: Cursor support is experimental and was not run against a real Cursor. Cursor also runs the hooks in Claude Code's settings files: install either this file or the Claude Code hook, not both, or each call is evaluated and scored twice. Only this file can fail closed (--fail-closed) and reports failed calls.";

fn install_output(command: &str, fail_closed: bool) -> Result<InstallOutput, &'static str> {
    Ok(InstallOutput {
        document: hooks_file(command, fail_closed),
        notes: Some(INSTALL_NOTE),
    })
}

/// The registry's descriptor of this adapter.
pub const ADAPTER: Adapter = Adapter {
    name: HARNESS,
    display_name: "Cursor (experimental)",
    client: ClientId::Cursor,
    pre_tool_use: &[PRE_TOOL_USE],
    event_keys: &[EVENT_KEY],
    can_ask: CAN_ASK,
    can_grant: CAN_GRANT,
    // Cursor makes some of these; for other calls it passes the model's on.
    is_unique_call_id: |_| false,
    sender: |_| None,
    parse,
    render,
    // With `failClosed`, Cursor blocks a call whose hook prints nothing.
    no_opinion: "{}",
    looks_like_pre_tool_use,
    install: Install {
        usage: "  telltale hooks cursor settings [--fail-closed] [COMMAND]
                                                  print the Cursor hooks.json (experimental; for
                                                  ~/.cursor/hooks.json or .cursor/hooks.json);
                                                  --fail-closed blocks tool calls if the hook fails;
                                                  do not install it next to the Claude Code hook,
                                                  which Cursor runs too",
        output: install_output,
        user_home: ".cursor",
        user_config_override: None,
        user_files: &["hooks.json"],
        project_files: &[".cursor/hooks.json"],
        system_files: &[],
        managed_files: &[if cfg!(any(windows, target_os = "macos")) {
            MachineInstallFile::Standard("Cursor/hooks.json")
        } else {
            MachineInstallFile::Standard("cursor/hooks.json")
        }],
        hook_table: "hooks",
        plugin_wrapper: None,
    },
    // Cursor reads exit 2 as a deny and ignores it on a post event.
    nameless_block: NamelessBlock::Exit(2),
    // Hook files stay below the user's home whatever `CURSOR_CONFIG_DIR` and
    // `CURSOR_DATA_DIR` say.
    home: None,
    rules: HostRules::Document(
        "cursor-self-protection.yaml",
        include_str!("../rules/cursor-self-protection.yaml"),
    ),
    // The CLI also installs itself as `agent`, too common a word to call a
    // harness launch.
    launchers: &["cursor", "cursor-agent"],
    packages: &[],
    harness_protections: &[
        "`settings --fail-closed` adds failClosed: true to the pre-execution hook entry: Cursor then blocks a tool call when the hook fails, prints nothing or does not answer in time. Only a hooks.json generated with the flag has it",
    ],
};

#[cfg(test)]
mod tests;
