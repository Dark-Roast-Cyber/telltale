//! Reads the lines of a Cursor transcript, as [`PiNativeRecord`]s: a message
//! with text and tool-call blocks is all one holds, and that is a message Pi's
//! mapper already maps. Cursor's identity and tool table replace Pi's
//! ([`ADAPTER`]). A known schema failure is terminal; there is no fallback
//! parser.
//!
//! A line is `{role, message: {content}}`, whose content is a string or
//! `text` and `tool_use` blocks, or a `turn_ended` or `metadata` marker with a
//! `type`. It has no ID, time, model, working directory or session, and a
//! `tool_use` block has no call ID.
//!
//! **The session is taken from the path**, which no other source does. Cursor
//! writes it nowhere else in the transcript, its hooks look a conversation's
//! transcript up by this name, and a source without sessions could not be
//! evaluated. Only the two layouts it writes count ([`session_of`]). A file in any
//! other place, the older `agent-transcripts/<id>.jsonl` included, has no
//! session and fails by itself, which the scan reports.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value};
use telltale_schema::clients::NativeSource;

use crate::acquisition::containment::{has_block, is_result, restore_calls, restore_type};
use crate::acquisition::{Containment, RecordReader, SessionMetadata, stated_text};
use crate::source_read::{SourceReadError, collect_string_values};
use crate::sources::pi::canonical::PiEntryAdapter;
use crate::sources::pi::native::{PiContentBlock, PiNativeRecord};

pub(crate) const ADAPTER: PiEntryAdapter = PiEntryAdapter {
    identity: NativeSource::CURSOR_AGENT_TRANSCRIPTS,
    tools: super::tools::TOOLS,
    metadata_entry_types: MARKERS,
};

/// Lines that are no message.
const MARKERS: &[&str] = &["turn_ended", "metadata"];

/// The directory of a workspace that holds its transcripts.
pub(crate) const TRANSCRIPTS: &str = "agent-transcripts";

/// The conversation whose transcript is at `path`:
/// `agent-transcripts/<id>/<id>.jsonl`, or for a subagent, which is a
/// conversation of its own, `agent-transcripts/<parent>/subagents/<id>.jsonl`.
/// Every ID must be a UUID.
fn session_of(path: &Path) -> Option<&str> {
    let id = path.file_stem()?.to_str().filter(|id| is_uuid(id))?;
    let directory = path.parent()?;
    let conversation = if directory.file_name()? == "subagents" {
        directory.parent()?
    } else {
        directory.file_name().filter(|name| *name == id)?;
        directory
    };
    conversation
        .file_name()?
        .to_str()
        .filter(|id| is_uuid(id))?;
    (conversation.parent()?.file_name()? == TRANSCRIPTS).then_some(id)
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[derive(Clone)]
pub(crate) struct CursorReader {
    session: Option<String>,
    source_sequence: u64,
    observed: u64,
    /// The lines whose role or block types were restored, by position.
    restored: BTreeSet<u64>,
}

impl CursorReader {
    pub(crate) fn new(path: &Path) -> Self {
        Self {
            session: session_of(path).map(str::to_owned),
            source_sequence: 0,
            observed: 0,
            restored: BTreeSet::new(),
        }
    }
}

impl RecordReader for CursorReader {
    type Record = PiNativeRecord;

    fn observe(&mut self, value: &mut Value) {
        if restore_types(value) {
            self.restored.insert(self.observed);
        }
        self.observed += 1;
    }

    fn read(&mut self, value: &Value) -> Result<PiNativeRecord, SourceReadError> {
        let restored = self.restored.contains(&self.source_sequence);
        let record = native_record(value, self.session.clone(), self.source_sequence, restored);
        self.source_sequence += 1;
        Ok(record)
    }

    fn rewind(&mut self, _bytes: usize) -> Result<bool, SourceReadError> {
        self.source_sequence = 0;
        Ok(false)
    }
}

/// Restores the role of a line, and the type of a block, that holds a call.
/// Returns whether the line is damaged.
fn restore_types(value: &mut Value) -> bool {
    if is_result(value, "role") {
        return false;
    }
    let content = value.pointer_mut("/message/content");
    let restored = restore_calls(content, "input", "tool_use");
    let holds_call = has_block(value.pointer("/message/content"), "tool_use");
    let role = holds_call.then_some("assistant");
    restore_type(value, "role", role, &["user"]) | restored
}

fn native_record(
    value: &Value,
    session_id: Option<String>,
    source_sequence: u64,
    restored: bool,
) -> PiNativeRecord {
    let mut containment = Containment::default();
    if restored {
        containment.unusable_content();
    }
    // Only these pass: Pi's own roles and types mean nothing here.
    let role = value
        .get("role")
        .and_then(Value::as_str)
        .filter(|role| matches!(*role, "user" | "assistant"));
    let marker = value
        .get("type")
        .and_then(Value::as_str)
        .filter(|kind| role.is_none() && MARKERS.contains(kind));
    let content = value.pointer("/message/content").filter(|_| role.is_some());
    let mut blocks = content
        .and_then(Value::as_array)
        .map(|blocks| blocks.iter().map(content_block).collect::<Vec<_>>());
    let mut contribution_strings = Vec::new();
    for block in blocks.iter_mut().flatten() {
        if let PiContentBlock::ToolCall {
            name, arguments, ..
        } = block
        {
            containment.optional_tool_name(name);
            containment.names(arguments);
            contribution_strings.extend(name.iter().cloned());
            contribution_strings.extend(arguments.iter().flat_map(collect_string_values));
        }
    }
    PiNativeRecord {
        is_object: value.is_object(),
        attestation: Ok(SessionMetadata::default()),
        source_sequence,
        session_position: source_sequence,
        repeats_id: false,
        native_id: None,
        contained: containment.code(),
        session_id,
        timestamp: None,
        discriminator: role.map(|_| "message").or(marker).map(str::to_owned),
        role: role.map(str::to_owned),
        message_content: content.filter(|content| content.is_string()).cloned(),
        blocks,
        tool_result: None,
        bash: None,
        contribution_strings,
        injected: None,
    }
}

fn content_block(value: &Value) -> PiContentBlock {
    let Some(block) = value.as_object() else {
        return PiContentBlock::Untyped;
    };
    match block.get("type").and_then(Value::as_str) {
        Some("text") => PiContentBlock::Text {
            text: block.get("text").and_then(Value::as_str).map(str::to_owned),
        },
        Some("tool_use") => tool_use(block),
        None => PiContentBlock::Untyped,
        _ => PiContentBlock::Unknown,
    }
}

/// A call as the tool it reaches. Cursor's model calls an MCP tool through
/// `CallMcpTool`, whose arguments name the server and the tool and hold the
/// tool's own; it gets the name an MCP tool has in other sources. Without
/// `arguments`, or with `null` there, the whole input is kept, because the key
/// is a third party's report. A tool of another namespace (`CallDynamicTool`)
/// keeps its name beside it. Some models see the built-in tools under a
/// `functions.` prefix.
fn tool_use(block: &Map<String, Value>) -> PiContentBlock {
    let name = stated_text(block.get("name"));
    let input = block.get("input");
    let call = |name: Option<String>, namespace: Option<String>, arguments: Option<Value>| {
        PiContentBlock::ToolCall {
            id: None,
            name,
            arguments,
            namespace,
        }
    };
    let part = |key: &str| {
        input
            .and_then(|input| input.get(key))
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_owned)
    };
    let inner = || {
        let arguments = input.and_then(|input| input.get("arguments"));
        arguments
            .filter(|arguments| !arguments.is_null())
            .or(input)
            .cloned()
    };
    let own = |name: &str| name.strip_prefix("functions.").unwrap_or(name).to_owned();
    let name = name.as_deref().map(own);
    let wrapped = match name.as_deref() {
        Some("CallMcpTool") => part("server")
            .zip(part("toolName"))
            .map(|(server, tool)| (format!("mcp__{server}__{tool}"), None)),
        Some("CallDynamicTool") => part("toolName").map(|tool| (tool, part("namespace"))),
        _ => None,
    };
    match wrapped {
        Some((tool, namespace)) => call(Some(tool), namespace, inner()),
        None => call(name, None, input.cloned()),
    }
}
