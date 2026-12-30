//! Google Antigravity's built-in tools: their kind and where their operands
//! sit in the arguments. See `tool_operation` for how a table is read.
//!
//! From the tool declarations CLI 1.5.30 sends its model, the published hooks
//! reference (both read 2026-12-30), and the names and argument keys that CLI and
//! desktop-app transcripts hold. Tools whose keys none of them shows have no
//! row. Transcripts also hold retired names, listed last.
//!
//! `edit_file` may carry its replacements in an `Edits` array of
//! `Target`/`Replacement` pairs, which keeps the structured reading.
//!
//! Hooks read only a command and the text of a file write past the structured
//! string bound; everything else that is long stays with `on_unevaluable`.

use telltale_schema::observation::ToolKind::{Delegate, FileRead, FileWrite, Other, Shell, Web};

use crate::tool_operation::ToolSpec;

pub(crate) const TOOLS: &[ToolSpec] = &[
    ToolSpec::new("run_command", Shell)
        .commands(&["CommandLine"])
        .text(&["CommandLine"]),
    ToolSpec::new("read_file", FileRead).read(&["Path"]),
    ToolSpec::new("write_file", FileWrite)
        .written(&["Path"])
        .authored(&["Content"])
        .text(&["Content"]),
    ToolSpec::new("edit_file", FileWrite)
        .written(&["Path"])
        .authored(&["Replacement"])
        .replaced(&["Target"])
        .text(&["Replacement", "Target"]),
    ToolSpec::new("read_url_content", Web).urls(&["Url"]),
    // A search carries a query, not a URL.
    ToolSpec::new("search_web", Web),
    // `Input` goes to a command that is already running.
    ToolSpec::new("manage_task", Other).session_text(&["Input"]),
    ToolSpec::new("schedule", Other).session_text(&["Prompt"]),
    ToolSpec::new("invoke_subagent", Delegate).session_text(&["Prompt"]),
    ToolSpec::new("define_subagent", Delegate).session_text(&["SystemPrompt", "system_prompt"]),
    ToolSpec::new("swarm", Delegate).session_text(&["brief"]),
    // A Python script that starts agents and calls tools; those calls are not
    // read out of it.
    ToolSpec::new("run_workflow", Other).session_text(&["Script"]),
    ToolSpec::new("send_message", Delegate).session_text(&["Message"]),
    ToolSpec::new("manage_subagents", Other),
    ToolSpec::new("update_steps", Other),
    ToolSpec::new("ask_question", Other),
    ToolSpec::new("generate_image", Other).session_text(&["Prompt"]),
    // An MCP tool is named in the arguments, unless its server is configured
    // to load eagerly (`mcp_<server>_<tool>`), which no table lists.
    ToolSpec::new("call_mcp_tool", Other),
    ToolSpec::new("list_resources", Other),
    ToolSpec::new("read_resource", Other),
    // Retired names of tools above, still in older transcripts. Hooks get the
    // current names only.
    ToolSpec::new("view_file", FileRead).read(&["AbsolutePath"]),
    ToolSpec::new("write_to_file", FileWrite)
        .written(&["TargetFile"])
        .authored(&["CodeContent"])
        .session_text(&["CodeContent"]),
    ToolSpec::new("replace_file_content", FileWrite)
        .written(&["TargetFile"])
        .authored(&["ReplacementContent"])
        .replaced(&["TargetContent"])
        .session_text(&["ReplacementContent", "TargetContent"]),
];
