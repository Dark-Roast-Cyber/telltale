//! Google Antigravity adapter (experimental): native hook stdin payload ->
//! runtime event, and runtime response -> native hook stdout. The CLI and the
//! desktop app read the same `hooks.json` and send the same payloads.
//!
//! Contract evidence: docs/hooks/harnesses/antigravity.md, with payloads and
//! blocks recorded from CLI 1.5.26 and 1.5.30 in print mode. Nothing has been
//! recorded from the desktop app. Unknown fields are ignored.
//!
//! What shapes everything here:
//!
//! - The vendor's changelog says that before CLI 1.5.27 a returned `deny` was
//!   silently ignored for some tools. The payload names no version, so this
//!   adapter cannot tell.
//! - In print mode an `ask` lets a call run that an allow rule or
//!   `--dangerously-skip-permissions` covers, and no payload field gives the run
//!   mode. [`CAN_ASK`] is `false`, so the runtime returns every `ask` as `deny`,
//!   and [`render`] never writes `ask`.
//! - A hook that crashes, times out, is missing or prints invalid output lets
//!   the call run, and there is no option to change that.
//! - `hookEventName` comes before `toolCall` in recorded payloads and after it
//!   in the documented ones. [`NamelessBlock`] answers a cut-off tool call that
//!   does not name its event.

use serde::Deserialize;
use serde_json::{Value, json};
use telltale_sources::antigravity_reached_tool;

use crate::ClientId;
use crate::hooks::harness::{Adapter, HostRules, Install, InstallOutput, NamelessBlock, Parsed};
use crate::hooks::harnesses::payload;
use crate::hooks::runtime::{Completion, Context, Event, Response, ToolCall, synthetic_call_id};
use crate::hooks::state::Verdict;

pub const HARNESS: &str = "antigravity";
/// The top-level payload key that names the hook event (CLI 1.5.4 and later).
pub const EVENT_KEY: &str = "hookEventName";
/// The pre-execution hook event: the only enforcement point.
pub const PRE_TOOL_USE: &str = "PreToolUse";
/// An `ask` is neither shown to a human nor refused in every run mode.
pub const CAN_ASK: bool = false;
/// No event carries a prompt that is known to be the user's: `lastUserInput`
/// repeats on every event, and a subagent's is written by a model.
pub const CAN_GRANT: bool = false;
/// The name of our entry in `hooks.json`.
pub const HOOK_NAME: &str = "telltale-hooks";

/// Used when a decision carries no reason.
const FALLBACK_REASON: &str = "Telltale Hooks denied this tool call.";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookInput {
    pub hook_event_name: String,
    pub conversation_id: String,
    /// The top-level conversation a subagent's belongs to (CLI 1.5.22 and
    /// later); equal to `conversationId` outside a subagent.
    #[serde(default)]
    pub root_conversation_id: Option<String>,
    /// Empty when the conversation has no workspace.
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub tool_call: Option<NativeCall>,
    /// The output text of a finished call (CLI 1.5.22 and later).
    #[serde(default)]
    pub result: Option<String>,
    /// Why a finished call failed; empty when it did not.
    #[serde(default)]
    pub error: Option<String>,
    /// On `Stop`: no background command or task is still running.
    #[serde(default)]
    pub fully_idle: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativeCall {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    /// `None` only when the key is absent (`null` is an input).
    #[serde(default, deserialize_with = "payload::present")]
    pub args: Option<Value>,
}

/// The session of a payload and, inside a subagent, the subagent's own
/// conversation. A conversation and its subagents are one session.
fn identity(input: &HookInput) -> (String, Option<String>) {
    match input.root_conversation_id.as_deref() {
        Some(root) if !root.is_empty() && root != input.conversation_id => {
            (root.to_owned(), Some(input.conversation_id.clone()))
        }
        _ => (input.conversation_id.clone(), None),
    }
}

fn tool_call(input: &HookInput) -> Result<ToolCall, &'static str> {
    let native = input.tool_call.as_ref().ok_or("toolCall")?;
    let tool_name = native
        .name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .ok_or("toolCall.name")?;
    // An MCP call is evaluated as the tool it reaches, on both of its events.
    let (tool_name, tool_input) =
        antigravity_reached_tool(&tool_name, native.args.clone().unwrap_or(Value::Null));
    let (session_id, agent_id) = identity(input);
    let key = match native.id.as_deref().filter(|id| !id.is_empty()) {
        // Equal on both events of one call; nothing says it is unique across
        // conversations, so it counts within its own.
        Some(id) => payload::composite_key([&input.conversation_id, id]),
        None => synthetic_call_id(&session_id, agent_id.as_deref(), &tool_name, &tool_input),
    };
    Ok(ToolCall {
        tool_use_id: Some(key),
        tool_name,
        input: tool_input,
    })
}

fn event(input: &HookInput) -> Result<Event, &'static str> {
    Ok(match input.hook_event_name.as_str() {
        PRE_TOOL_USE => {
            let call = tool_call(input)?;
            // Evaluated by its arguments, so a call without them is unusable
            // rather than an empty call.
            if input.tool_call.as_ref().is_some_and(|c| c.args.is_none()) {
                return Err("toolCall.args");
            }
            Event::ToolRequested(call)
        }
        "PostToolUse" => Event::ToolFinished {
            // A command that exits non-zero has an empty `error`: its exit code is
            // only in the result text.
            completion: match input.error.as_deref() {
                None | Some("") => Completion::Completed,
                Some(_) => Completion::Failed,
            },
            call: tool_call(input)?,
            result_text: input.result.clone().unwrap_or_default(),
            duration_ms: None,
        },
        // With a background command still running, its call is not settled.
        "Stop" if input.fully_idle == Some(true) => Event::TurnSettled,
        _ => Event::Other,
    })
}

fn parse(bytes: &[u8]) -> Parsed {
    let Ok(input) = serde_json::from_slice::<HookInput>(bytes) else {
        return Parsed::Invalid("payload_invalid_json");
    };
    let unusable = Parsed::Unusable {
        hook_event: input.hook_event_name.clone(),
        code: "payload_missing_field",
    };
    if input.conversation_id.is_empty() {
        return unusable;
    }
    let (session_id, agent_id) = identity(&input);
    let ctx = Context {
        harness: HARNESS,
        hook_event: input.hook_event_name.clone(),
        session_id,
        agent_id,
        agent_type: None,
        prompt_id: None,
        permission_mode: None,
        cwd: input.cwd.clone().filter(|cwd| !cwd.is_empty()),
        can_ask: CAN_ASK,
        can_grant: CAN_GRANT,
    };
    match event(&input) {
        Ok(event) => Parsed::Event(ctx, event),
        Err(_) => unusable,
    }
}

/// Native stdout for a response, or `None` to print nothing (exit 0, no
/// opinion).
///
/// Only a pre-execution deny is ever written, with a non-empty reason. An
/// `ask` that reached this point despite [`CAN_ASK`] is written as a deny. No
/// other event takes an answer from this hook: `PostToolUse` output can only
/// replace the result, and a `Stop` answer only keeps the agent running.
pub fn render(hook_event: &str, response: &Response) -> Option<Value> {
    let Response::Decision(decision) = response else {
        return None;
    };
    if hook_event != PRE_TOOL_USE || decision.verdict() == Verdict::Allow {
        return None;
    }
    let reason = match decision.reason().trim() {
        "" => FALLBACK_REASON,
        reason => reason,
    };
    Some(json!({"decision": "deny", "reason": reason}))
}

/// The `hooks.json` document that registers this hook: one named entry. Tool
/// events take matcher groups and `Stop` takes handlers directly.
///
/// A tool event gets 60 seconds, not Antigravity's default of 30: a timeout lets
/// the call run, with no option to change that, and an evaluation can pass its own
/// limit of 25 seconds, because a scan already running is not interrupted. That a
/// value over the default is honored is untested.
pub fn hooks_file(command: &str) -> Value {
    let handler = |timeout: u64| json!({"type": "command", "command": command, "timeout": timeout});
    json!({
        HOOK_NAME: {
            "PreToolUse": [{"matcher": "", "hooks": [handler(60)]}],
            "PostToolUse": [{"matcher": "", "hooks": [handler(60)]}],
            "Stop": [handler(10)],
        }
    })
}

/// Install notes for [`hooks_file`], printed to stderr by
/// `telltale hooks antigravity settings`.
pub const INSTALL_NOTES: &str = "\
Experimental. Needs Antigravity CLI 1.5.27 or later (`agy --version`): its changelog
says earlier versions silently ignored a hook's deny on some tools and ran the
call. This hook cannot see the version, so it does not warn about an older one.
Blocks are verified only for CLI 1.5.30 in print mode (`agy -p`) on Linux. The
desktop app is unverified, and which of its versions has that fix is not known.
Install:
  1. Save this document as ~/.gemini/config/hooks.json, or merge its
     \"telltale-hooks\" entry into an existing one. Keep that name:
     `telltale hooks status` looks for it. The CLI and the desktop app both
     read this file.
  2. In the CLI, `/hooks` lists the hooks that are active.
Limits: Antigravity runs a tool call whenever a hook fails (crash, timeout,
invalid output, missing binary), and there is no option to change that. An
approval request is returned as a deny.";

/// Why `antigravity settings --fail-closed` refuses instead of printing.
pub const NO_FAIL_CLOSED: &str = "\
telltale hooks: --fail-closed is not available for Antigravity. It runs a tool
call whenever a user or workspace hook fails (crash, timeout, invalid output,
missing binary) and has no option to change that, so no hooks.json can make this
hook fail closed. Nothing was printed. Run `telltale hooks antigravity settings`
for the hook config.";

fn install_output(command: &str, fail_closed: bool) -> Result<InstallOutput, &'static str> {
    if fail_closed {
        return Err(NO_FAIL_CLOSED);
    }
    Ok(InstallOutput {
        document: hooks_file(command),
        notes: Some(INSTALL_NOTES),
    })
}

/// The registry's descriptor of this adapter.
pub const ADAPTER: Adapter = Adapter {
    name: HARNESS,
    display_name: "Google Antigravity (experimental)",
    client: ClientId::Antigravity,
    pre_tool_use: &[PRE_TOOL_USE],
    event_keys: &[EVENT_KEY],
    can_ask: CAN_ASK,
    can_grant: CAN_GRANT,
    is_unique_call_id: |_| false,
    // Documented: it runs no other harness's hooks. No harness read so far runs
    // the hooks of `~/.gemini/config`.
    sender: |_| None,
    parse,
    render,
    // Printing nothing leaves the call to the CLI's own permission check.
    no_opinion: "",
    looks_like_pre_tool_use: |bytes| payload::names_event_as(bytes, EVENT_KEY, PRE_TOOL_USE),
    install: Install {
        usage: "  telltale hooks antigravity settings [COMMAND]   print ~/.gemini/config/hooks.json (experimental; install
                                                  steps on stderr); Antigravity has no fail-closed
                                                  option, so --fail-closed is refused",
        output: install_output,
        user_home: ".gemini/config",
        user_config_override: None,
        user_files: &["hooks.json"],
        project_files: &[".agents/hooks.json"],
        system_files: &[],
        managed_files: &[],
        hook_table: HOOK_NAME,
        plugin_wrapper: None,
    },
    // Documented: `decision` acts on PreToolUse, and on Stop only `continue`
    // does. PostToolUse has no `decision`.
    nameless_block: NamelessBlock::DenyOnStdout,
    // No environment variable moves `~/.gemini` (CLI 1.5.26); launch flags do,
    // which the rules below cover.
    home: None,
    rules: HostRules::Document(
        "antigravity-self-protection.yaml",
        include_str!("../rules/antigravity-self-protection.yaml"),
    ),
    // The CLI. The name of the app is an ordinary word and a directory name.
    launchers: &["agy"],
    packages: &[],
    harness_protections: &[
        "none known: Antigravity runs a tool call when the hook fails, does not answer in time or cannot start, and no option changes that",
    ],
};

#[cfg(test)]
mod tests;
