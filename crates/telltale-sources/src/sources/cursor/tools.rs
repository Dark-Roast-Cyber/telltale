//! Cursor's built-in tools: their kind and where their operands sit in the
//! arguments. See `tool_operation` for how a table is read.
//!
//! Cursor names an operand in two ways, and one row holds both. Its hooks send
//! `file_path` and `content` (the code of `cursor-agent` 2026.08.04-aaa8809).
//! Its transcripts keep what the model sent, such as `path` and `contents`; the
//! server defines those tools, so the shipped code does not list their keys.
//! `Shell` and `Read` were seen in a transcript that version wrote. The
//! transcript keys of `Write`, `StrReplace`, `Delete`, `Grep`, `Glob`,
//! `WebSearch`, `ApplyPatch` and `Task` come only from other projects' notes
//! on real transcripts, and are here because a missed write is worse than a
//! row that never matches.

use telltale_schema::observation::ToolKind::{Delegate, FileRead, FileWrite, Other, Shell, Web};

use crate::tool_operation::ToolSpec;

pub(crate) const TOOLS: &[ToolSpec] = &[
    ToolSpec::new("Shell", Shell)
        .commands(&["command"])
        .text(&["command"]),
    // Input to a running shell. A hook gets its length only.
    ToolSpec::new("WriteShellStdin", Other),
    ToolSpec::new("Read", FileRead).read(&["path", "file_path"]),
    // The search root is optional: a search names none to search the workspace.
    ToolSpec::new("Grep", FileRead)
        .read(&["path", "file_path"])
        .optional(),
    ToolSpec::new("Glob", FileRead)
        .read(&["target_directory"])
        .optional(),
    ToolSpec::new("List", FileRead).read(&["file_path"]),
    ToolSpec::new("ReadLints", FileRead)
        .read(&["file_path"])
        .optional(),
    // A hook gets an edit as the whole file it results in. Claude Code's row of
    // this name already lets a hook journal hold a long `content`.
    ToolSpec::new("Write", FileWrite)
        .written(&["path", "file_path"])
        .authored(&["contents", "content"])
        .session_text(&["contents", "content"]),
    // Only transcripts name this and `ApplyPatch`.
    ToolSpec::new("StrReplace", FileWrite)
        .written(&["path"])
        .authored(&["new_string"])
        .replaced(&["old_string"])
        .session_text(&["old_string", "new_string"]),
    // The patch is the whole argument text.
    ToolSpec::new("ApplyPatch", FileWrite)
        .patch(&[])
        .session_whole_text(),
    ToolSpec::new("Delete", FileWrite).written(&["path", "file_path"]),
    ToolSpec::new("Fetch", Web).urls(&["url"]),
    ToolSpec::new("WebSearch", Web),
    ToolSpec::new("Task", Delegate).text(&["prompt"]),
    ToolSpec::new("ListMcpResources", Other),
    // Saves the resource to a file only when it names one.
    ToolSpec::new("FetchMcpResource", Other)
        .written(&["download_path"])
        .optional(),
    ToolSpec::new("ComputerUse", Other),
    ToolSpec::new("RecordScreen", Other),
];
