//! Codex's built-in tools: their kind and where their operands sit in the
//! arguments. See `tool_operation` for how a table is read.
//!
//! A function call's arguments are one JSON-encoded string, so a tool whose
//! arguments hold authored text (a command, terminal input or a message to
//! another agent) declares the whole string as text.

use serde_json::Value;
use telltale_schema::observation::{
    JsonValue,
    ToolKind::{Delegate, FileRead, FileWrite, Other, Shell, Web},
    ToolOperation, shell_quoted_argv,
};

use crate::sources::script::{Inputs, patch_contents, script_calls};
use crate::tool_operation::{Members, ToolSpec};

const PARALLEL: &str = "multi_tool_use.parallel";
const PATCH_KEYS: &[&str] = &["input", "command", "patch"];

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
        .patch(PATCH_KEYS)
        .session_text(PATCH_KEYS)
        .whole_text(),
    // The code-mode tool runs a script that calls other tools. It is the
    // argument text, or one of these keys.
    ToolSpec::new("exec", Other)
        .session_text(&["command", "cmd"])
        .whole_text()
        .script(exec_calls),
    // Holds other calls, as JSON.
    ToolSpec::new(PARALLEL, Other)
        .session_text(&["command", "cmd"])
        .session_whole_text()
        .script(parallel_calls),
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

/// The calls that `multi_tool_use.parallel` holds: a list `tool_uses`, each entry with
/// the tool as `recipient_name`, `functions.<name>` for a built-in one, and its
/// arguments as `parameters`. Each is read as a call of its own is. `None` where there
/// is no such list.
fn parallel_calls(arguments: Option<&JsonValue>) -> Option<ToolOperation> {
    let Some(JsonValue::String(text)) = arguments else {
        return None;
    };
    let arguments: Value = serde_json::from_str(text).ok()?;
    let uses = arguments.get("tool_uses")?.as_array()?;
    let operation = ToolOperation::new(Other).with_replaces_command();
    Some(uses.iter().fold(operation, with_parallel_call))
}

fn with_parallel_call(operation: ToolOperation, entry: &Value) -> ToolOperation {
    let name = entry["recipient_name"].as_str().unwrap_or_default();
    let name = name.strip_prefix("functions.").unwrap_or(name);
    // Text is a script or a patch, or an encoded object.
    let (parameters, text) = match &entry["parameters"] {
        Value::String(text) => (serde_json::from_str(text).unwrap_or_default(), text.clone()),
        parameters => (parameters.clone(), parameters.to_string()),
    };
    let text = JsonValue::string(text);
    let row = TOOLS
        .iter()
        .find(|spec| spec.name() == name && name != PARALLEL);
    let call = row.map_or(ToolOperation::new(Other), |spec| {
        spec.operation(Some(&text), true, false)
    });
    let mut commands = call.commands().to_vec();
    let mut authored = call.authored_contents().to_vec();
    if call.has_roles() {
        authored.push(
            patch_contents(&patch_text(&text).unwrap_or_default())
                .1
                .join("\n"),
        );
    } else if !call.replaces_command() {
        let command = ["cmd", "command"]
            .iter()
            .find_map(|key| command_of(parameters.get(key)?));
        commands = command.into_iter().collect();
    }
    let operation = commands
        .into_iter()
        .fold(operation, ToolOperation::with_command);
    let operation = authored
        .into_iter()
        .fold(operation, ToolOperation::with_authored_content);
    let paths = call.written_paths().iter();
    let operation = paths.fold(operation, ToolOperation::with_written_path);
    let operation = call
        .read_paths()
        .iter()
        .fold(operation, ToolOperation::with_read_path);
    call.urls().iter().fold(operation, ToolOperation::with_url)
}

fn patch_text(arguments: &JsonValue) -> Option<String> {
    let members = Members::of(Some(arguments));
    let raw = members.raw().map(str::to_owned);
    raw.or_else(|| PATCH_KEYS.iter().find_map(|key| members.text(key)))
}

/// A command given as text or as an argv.
fn command_of(value: &Value) -> Option<String> {
    if let Value::String(command) = value {
        return Some(command.clone());
    }
    let words = value.as_array()?.iter();
    let words = words.map(|word| word.as_str().map(JsonValue::string));
    shell_quoted_argv(&JsonValue::array(words.collect::<Option<_>>()?))
}

#[cfg(test)]
mod tests;
