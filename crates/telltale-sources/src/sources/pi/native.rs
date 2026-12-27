//! Crate-private Pi JSONL entry structures and their extraction. A known
//! schema failure is terminal; there is no fallback parser.
//!
//! A Pi session file names its session once, in the `session` header; no other
//! entry carries a session ID. Every entry of the file therefore belongs to
//! the header's session, and two headers naming different sessions are a
//! conflicting ownership claim.

use serde_json::Value;
use std::collections::BTreeSet;

use crate::acquisition::containment::{has_block, is_result, restore_calls, restore_type};
use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{
    AcquisitionError, Containment, RecordReader, SessionClaim, SessionMetadata, stated_session,
    stated_text,
};
use crate::source_read::{SourceReadError, collect_string_values};
use telltale_schema::record::RecordKind;

/// Entry types that carry session state, not conversation turns: they are
/// counted and never projected as activity. `custom_message` (extension
/// context) and `context_edit` (a later rewrite of an earlier entry's model
/// context) are kept out as well: the append-only record of what was
/// requested and returned is the evidence, not a later view of it.
pub(crate) const METADATA_ENTRY_TYPES: &[&str] = &[
    "session",
    "thinking_level_change",
    "model_change",
    "usage",
    "compaction",
    "branch_summary",
    "custom",
    "custom_message",
    "context_edit",
    "label",
    "session_info",
];

/// Message roles that are injected context rather than a turn: the system
/// prompt, extension messages and branch and compaction summaries.
pub(crate) const METADATA_MESSAGE_ROLES: &[&str] =
    &["system", "custom", "branchSummary", "compactionSummary"];

#[derive(Debug, Clone)]
pub(crate) enum PiContentBlock {
    Text {
        text: Option<String>,
    },
    ToolCall {
        id: Option<String>,
        name: Option<String>,
        arguments: Option<Value>,
        /// Set for a call to a dynamically loaded or namespaced tool.
        namespace: Option<String>,
    },
    /// Reasoning and image blocks carry no text or tool facts; projection
    /// drops them from the message instead of rejecting the entry.
    Ignored,
    /// No object with a type.
    Untyped,
    Unknown,
}

/// A `toolResult` message.
#[derive(Debug, Clone)]
pub(crate) struct PiToolResult {
    pub(crate) call_id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) content: Option<Value>,
    pub(crate) is_error: Option<bool>,
    pub(crate) is_error_present: bool,
}

/// A `bashExecution` message: a command the user ran with `!` in the session.
#[derive(Debug, Clone)]
pub(crate) struct PiBashExecution {
    pub(crate) command: Option<String>,
    pub(crate) output: Option<Value>,
    pub(crate) exit_code: Option<i64>,
    pub(crate) exit_code_present: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PiNativeRecord {
    pub(crate) is_object: bool,
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    pub(crate) source_sequence: u64,
    /// The entry's position in its session, by which an entry without an ID is
    /// known. A store gets rows in every session, so `source_sequence` changes.
    pub(crate) session_position: u64,
    /// An entry created before it has the same ID, whatever their order.
    pub(crate) repeats_id: bool,
    /// The entry's own `id`; the header's is the session ID.
    pub(crate) native_id: Option<String>,
    /// The code of what the entry is evaluated without.
    pub(crate) contained: Option<&'static str>,
    pub(crate) session_id: Option<String>,
    pub(crate) timestamp: Option<String>,
    /// The entry `type`.
    pub(crate) discriminator: Option<String>,
    /// `message.role` of a `message` entry.
    pub(crate) role: Option<String>,
    /// String `message.content`.
    pub(crate) message_content: Option<Value>,
    /// Array `message.content`.
    pub(crate) blocks: Option<Vec<PiContentBlock>>,
    pub(crate) tool_result: Option<PiToolResult>,
    pub(crate) bash: Option<PiBashExecution>,
    /// Source strings scanned for tool-call activity contributions. Empty unless
    /// this unit is an accounting tool call.
    pub(crate) contribution_strings: Vec<String>,
    /// The harness wrote this user message. Pi keeps such text in entries of
    /// their own; a store that holds Pi entries sets this from its own fields.
    pub(crate) injected: Option<InjectedText>,
}

/// Reads the entries of one session file. The `session` headers name the
/// session of every entry, before them too, so they are found first.
#[derive(Clone)]
pub(crate) struct PiReader {
    source_sequence: u64,
    observed: u64,
    /// The headers' session ID, or the first failure among them.
    ownership: Result<SessionClaim, AcquisitionError>,
    /// The entries whose types were restored, by position.
    restored: BTreeSet<u64>,
}

impl PiReader {
    pub(crate) fn new() -> Self {
        Self {
            source_sequence: 0,
            observed: 0,
            ownership: Ok(SessionClaim::default()),
            restored: BTreeSet::new(),
        }
    }
}

impl RecordReader for PiReader {
    type Record = PiNativeRecord;

    fn observe(&mut self, value: &mut Value) {
        if value.get("type").and_then(Value::as_str) == Some("session")
            && let Some(id) = value.get("id")
            && let Ok(claim) = &mut self.ownership
            && let Err(error) = claim.observe(id)
        {
            self.ownership = Err(error);
        }
        if restore_types(value) {
            self.restored.insert(self.observed);
        }
        self.observed += 1;
    }

    fn read(&mut self, value: &Value) -> Result<PiNativeRecord, SourceReadError> {
        let restored = self.restored.contains(&self.source_sequence);
        let record = pi_native_record(value, &self.ownership, self.source_sequence, restored);
        self.source_sequence += 1;
        Ok(record)
    }

    fn rewind(&mut self, _bytes: usize) -> Result<bool, SourceReadError> {
        self.source_sequence = 0;
        Ok(false)
    }
}

/// Whose the entries of one session of a store are. `owner` is the session ID the
/// store reports outside the entries (a database column): it joins the `session`
/// headers' IDs, and any disagreement is conflicting ownership. `values` are all
/// entries of the session that can be read.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(crate) fn pi_ownership<'a>(
    owner: &str,
    values: impl IntoIterator<Item = &'a Value>,
) -> Result<SessionClaim, AcquisitionError> {
    let owner = Value::String(owner.to_owned());
    let headers = values
        .into_iter()
        .filter(|value| value.get("type").and_then(Value::as_str) == Some("session"))
        .filter_map(|header| header.get("id"));
    let mut claim = SessionClaim::default();
    std::iter::once(&owner)
        .chain(headers)
        .try_for_each(|id| claim.observe(id))
        .map(|()| claim)
}

/// Adjacent entries of a session of a store, in order, whose `source_sequence`
/// values start at `first_sequence`.
#[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
pub(crate) fn pi_native_records(
    values: Vec<Value>,
    ownership: &Result<SessionClaim, AcquisitionError>,
    first_sequence: u64,
) -> Vec<PiNativeRecord> {
    values
        .into_iter()
        .zip(first_sequence..)
        .map(|(mut value, sequence)| {
            let restored = restore_types(&mut value);
            pi_native_record(&value, ownership, sequence, restored)
        })
        .collect()
}

/// Restores the type of an entry or content block, and the role of a message,
/// that holds a call. What the harness writes for something else stays that. Returns
/// whether the entry is damaged.
fn restore_types(value: &mut Value) -> bool {
    let Some(message) = value.get_mut("message").filter(|value| value.is_object()) else {
        return false;
    };
    // A result names its call, also where its role is damaged.
    let is_told = matches!(message["role"].as_str(), Some("user" | "assistant"));
    if is_result(message, "role") || !is_told && message["toolCallId"].is_string() {
        // It is listed where its role does not say so.
        let role = message["role"].as_str().unwrap_or_default();
        let is_known = role == "toolResult" || METADATA_MESSAGE_ROLES.contains(&role);
        let kind = value["type"].as_str().unwrap_or_default();
        return !is_known && !METADATA_ENTRY_TYPES.contains(&kind);
    }
    let mut restored = restore_calls(message.get_mut("content"), "arguments", "toolCall");
    let shape = if has_block(message.get("content"), "toolCall") {
        Some("assistant")
    } else {
        message["command"].is_string().then_some("bashExecution")
    };
    if !matches!(message["role"].as_str(), Some("user")) {
        restored |= restore_type(message, "role", shape, METADATA_MESSAGE_ROLES);
    }
    let shape = shape.and(Some("message"));
    restore_type(value, "type", shape, METADATA_ENTRY_TYPES) | restored
}

fn pi_native_record(
    value: &Value,
    ownership: &Result<SessionClaim, AcquisitionError>,
    source_sequence: u64,
    restored: bool,
) -> PiNativeRecord {
    let mut containment = Containment::default();
    if restored {
        containment.unusable_content();
    }
    if ownership.as_ref().is_ok_and(SessionClaim::is_marked) {
        containment.unusable_session();
    }
    let session_id = ownership.clone().ok().and_then(SessionClaim::into_id);
    let discriminator = value.get("type").and_then(Value::as_str);
    let message = (discriminator == Some("message"))
        .then(|| value.get("message"))
        .flatten()
        .filter(|message| message.is_object());
    let role = message
        .and_then(|message| message.get("role"))
        .and_then(Value::as_str);
    let conversational = matches!(role, Some("user" | "assistant"));
    let source_blocks = conversational
        .then(|| message.and_then(|message| message.get("content")))
        .flatten()
        .and_then(Value::as_array);
    // Only mapped messages interpret this array as content blocks.
    // Metadata entries and injected-context roles remain opaque.
    let mut blocks =
        source_blocks.map(|blocks| blocks.iter().map(content_block).collect::<Vec<_>>());
    for block in blocks.iter_mut().flatten() {
        if let PiContentBlock::ToolCall {
            id,
            name,
            arguments,
            ..
        } = block
        {
            containment.block_call_id(id);
            containment.optional_tool_name(name);
            containment.names(arguments);
        }
    }
    let message_content = conversational
        .then(|| message.and_then(|message| message.get("content")))
        .flatten()
        .filter(|content| content.is_string())
        .cloned();
    let mut tool_result = message
        .filter(|_| role == Some("toolResult"))
        .map(tool_result);
    if let Some(result) = &mut tool_result {
        containment.optional_call_id(&mut result.call_id);
        containment.optional_tool_name(&mut result.name);
        containment.result_names(&mut result.content);
    }
    let mut bash = message
        .filter(|_| role == Some("bashExecution"))
        .map(bash_execution);
    if let Some(bash) = &mut bash {
        containment.result_names(&mut bash.output);
    }

    let mut contribution_strings = Vec::new();
    for block in blocks.iter().flatten() {
        if let PiContentBlock::ToolCall {
            name, arguments, ..
        } = block
        {
            contribution_strings.extend(name.iter().cloned());
            contribution_strings.extend(arguments.iter().flat_map(collect_string_values));
        }
    }
    if let Some(command) = bash.as_ref().and_then(|bash| bash.command.as_ref()) {
        contribution_strings.push(command.clone());
    }

    let mut native_id = value
        .get("id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if discriminator == Some("session") {
        // The header's id is the session's; a bad one beside a good owner is
        // its own.
        if value
            .get("id")
            .and_then(stated_session)
            .is_some_and(|(_, usable)| !usable)
        {
            containment.unusable_session();
            native_id = None;
        }
    } else {
        containment.record_id(&mut native_id);
    }
    let attestation = match ownership {
        Ok(_) => attestation(discriminator, value, message, &mut containment),
        Err(error) => Err(*error),
    };

    PiNativeRecord {
        is_object: value.is_object(),
        attestation,
        contained: containment.code(),
        source_sequence,
        session_position: source_sequence,
        repeats_id: false,
        native_id,
        session_id,
        timestamp: value
            .get("timestamp")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        discriminator: discriminator.map(ToOwned::to_owned),
        role: role.map(ToOwned::to_owned),
        message_content,
        blocks,
        tool_result,
        bash,
        contribution_strings,
        injected: None,
    }
}

impl PiNativeRecord {
    pub(crate) fn accounting_kind(&self) -> RecordKind {
        match (self.discriminator.as_deref(), self.role.as_deref()) {
            (Some("session"), _) => RecordKind::SessionMeta,
            (Some("message"), Some("user")) => RecordKind::UserMessage,
            (Some("message"), Some("assistant")) if self.has_tool_call() => RecordKind::ToolCall,
            (Some("message"), Some("assistant")) => RecordKind::AssistantMessage,
            (Some("message"), Some("toolResult")) => RecordKind::ToolResult,
            (Some("message"), Some("bashExecution")) => RecordKind::ToolCall,
            _ => RecordKind::Other,
        }
    }

    /// One name per tool call of this unit, in source order. A unit without
    /// a `toolCall` block reports one unnamed call.
    pub(crate) fn accounting_tool_names(&self) -> Vec<Option<&str>> {
        if self.bash.is_some() {
            return vec![Some("bashExecution")];
        }
        let names = self
            .blocks
            .iter()
            .flatten()
            .filter_map(|block| match block {
                PiContentBlock::ToolCall { name, .. } => Some(name.as_deref()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if names.is_empty() { vec![None] } else { names }
    }

    pub(crate) fn contribution_strings(&self) -> &[String] {
        &self.contribution_strings
    }

    fn has_tool_call(&self) -> bool {
        self.blocks.as_ref().is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| matches!(block, PiContentBlock::ToolCall { .. }))
        })
    }
}

/// Model and provider: an assistant message names the ones that answered it,
/// and a `model_change` entry the ones selected.
fn attestation(
    discriminator: Option<&str>,
    value: &Value,
    message: Option<&Value>,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    match discriminator {
        Some("model_change") => containment.metadata(value, &[], &["modelId"], &["provider"]),
        Some("message") => match message {
            Some(message) if message.get("role").and_then(Value::as_str) == Some("assistant") => {
                containment.metadata(message, &[], &["model"], &["provider"])
            }
            _ => Ok(SessionMetadata::default()),
        },
        _ => Ok(SessionMetadata::default()),
    }
}

fn content_block(value: &Value) -> PiContentBlock {
    let Some(object) = value.as_object() else {
        return PiContentBlock::Untyped;
    };
    let string = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    match object.get("type").and_then(Value::as_str) {
        Some("text") => PiContentBlock::Text {
            text: string("text"),
        },
        Some("toolCall") => PiContentBlock::ToolCall {
            id: stated_text(object.get("id")),
            name: stated_text(object.get("name")),
            arguments: object.get("arguments").cloned(),
            namespace: string("namespace"),
        },
        Some("thinking" | "image") => PiContentBlock::Ignored,
        None => PiContentBlock::Untyped,
        _ => PiContentBlock::Unknown,
    }
}

fn tool_result(message: &Value) -> PiToolResult {
    let is_error = message.get("isError");
    PiToolResult {
        call_id: stated_text(message.get("toolCallId")),
        name: stated_text(message.get("toolName")),
        content: message.get("content").cloned(),
        is_error: is_error.and_then(Value::as_bool),
        is_error_present: is_error.is_some(),
    }
}

fn bash_execution(message: &Value) -> PiBashExecution {
    // `exitCode` is absent or null when the command was cancelled or killed.
    let exit_code = message.get("exitCode").filter(|value| !value.is_null());
    PiBashExecution {
        command: message
            .get("command")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        output: message.get("output").cloned(),
        exit_code: exit_code.and_then(Value::as_i64),
        exit_code_present: exit_code.is_some(),
    }
}
