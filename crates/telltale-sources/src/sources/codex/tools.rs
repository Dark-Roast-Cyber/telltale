//! Codex's built-in tools: their kind and where their operands sit in the
//! arguments. See `tool_operation` for how a table is read.
//!
//! A function call's arguments are one JSON-encoded string, so a tool whose
//! arguments hold authored text (a command, terminal input or a message to
//! another agent) declares the whole string as text.

use telltale_schema::observation::{
    JsonValue,
    ToolKind::{Delegate, FileRead, FileWrite, Other, Shell, Web},
    ToolOperation,
};

use crate::sources::script::{Inputs, script_calls};
use crate::tool_operation::{Members, ToolSpec};

pub(crate) const TOOLS: &[ToolSpec] = &[
    // The command is an argv array.
    ToolSpec::new("shell", Shell)
        .commands(&["command"])
        .session_text(&["command"])
        .session_whole_text(),
    ToolSpec::new("local_shell", Shell)
        .commands(&["command"])
        .session_text(&["command"])
        .session_whole_text(),
    ToolSpec::new("shell_command", Shell)
        .commands(&["command"])
        .session_text(&["command"])
        .session_whole_text(),
    ToolSpec::new("exec_command", Shell)
        .commands(&["cmd"])
        .session_text(&["cmd"])
        .session_whole_text(),
    // A patch arrives as freeform text or under one of these keys.
    ToolSpec::new("apply_patch", FileWrite)
        .patch(&["input", "command", "patch"])
        .session_text(&["input", "command", "patch"])
        .whole_text(),
    // The code-mode script tools run a script that calls other tools. It is
    // the argument text, or one of these keys.
    ToolSpec::new("exec", Other)
        .session_text(&["command", "cmd"])
        .whole_text()
        .script(exec_calls),
    ToolSpec::new("multi_tool_use.parallel", Other)
        .session_text(&["command", "cmd"])
        .session_whole_text()
        .script(exec_calls),
    // A hosted search carries the action it ran: only opening a page has a URL.
    ToolSpec::new("web_search", Web).urls(&["url"]).optional(),
    ToolSpec::new("spawn_agent", Delegate).session_whole_text(),
    ToolSpec::new("write_stdin", Other).session_whole_text(),
    ToolSpec::new("view_image", FileRead).read(&["path"]),
    ToolSpec::new("update_plan", Other),
    ToolSpec::new("request_permissions", Other),
    ToolSpec::new("request_user_input", Other),
    ToolSpec::new("request_user_input_async", Other),
    ToolSpec::new("send_message_to_user_async", Other),
    ToolSpec::new("get_context_remaining", Other),
    ToolSpec::new("new_context", Other),
    ToolSpec::new("curr_time", Other),
    ToolSpec::new("sleep", Other),
    ToolSpec::new("tool_search", Other),
    ToolSpec::new("list_available_plugins_to_install", Other),
    ToolSpec::new("request_plugin_install", Other),
    ToolSpec::new("list_mcp_resources", Other),
    ToolSpec::new("list_mcp_resource_templates", Other),
    ToolSpec::new("read_mcp_resource", Other),
    ToolSpec::new("send_input", Delegate).session_whole_text(),
    ToolSpec::new("resume_agent", Delegate),
    ToolSpec::new("wait_agent", Other),
    ToolSpec::new("close_agent", Other),
    ToolSpec::new("send_message", Delegate).session_whole_text(),
    ToolSpec::new("followup_task", Delegate).session_whole_text(),
    ToolSpec::new("interrupt_agent", Other),
    ToolSpec::new("list_agents", Other),
    ToolSpec::new("wait_for_environment", Other),
    ToolSpec::new("wait", Other),
    ToolSpec::new("imagegen", Other),
    ToolSpec::new("test_sync_tool", Other),
];

/// The calls of a code-mode script ([`script_calls`]). A script that names no tool is
/// left to the row, as is one that cannot be read: its text is then read as the
/// command, which can only add matches.
fn exec_calls(arguments: Option<&JsonValue>) -> Option<ToolOperation> {
    script_calls(&script_text(arguments)?, TOOLS, &Inputs::new())
}

/// The script: the argument text, or the command member of an argument object, which
/// can be encoded.
fn script_text(arguments: Option<&JsonValue>) -> Option<String> {
    let members = Members::of(arguments);
    let raw = members.raw().map(str::to_owned);
    raw.or_else(|| ["cmd", "command"].iter().find_map(|key| members.text(key)))
}

#[cfg(test)]
mod tests;
