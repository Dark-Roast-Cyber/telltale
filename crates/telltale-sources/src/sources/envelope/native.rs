//! Envelope record structures and their extraction from JSONL. A known schema
//! failure is terminal; there is no fallback parser.

use crate::acquisition::{
    AcquisitionError, Containment, RecordReader, SessionMetadata, first_stated_text, stated_text,
};
use serde_json::Value;
use std::collections::BTreeSet;

use super::EnvelopeAdapter;
use super::canonical::repeats_calls;
use crate::acquisition::containment::{
    has_block, is_arguments, is_result, is_result_kind, lacks_session, own_session_marker,
    restore_calls, restore_type,
};
use crate::acquisition::transcript::InjectedText;
use crate::source_read::{SourceReadError, collect_request_strings};
use telltale_schema::record::RecordKind;
#[cfg(test)]
use telltale_schema::source::Source;

#[derive(Clone)]
pub(crate) enum ContentBlock {
    Text {
        text: Option<String>,
    },
    ToolUse {
        call_id: Option<String>,
        name: Option<String>,
        input: Option<Value>,
        input_present: bool,
    },
    ToolResult {
        call_id: Option<String>,
        name: Option<String>,
        result: Option<Value>,
        result_present: bool,
        /// Whether the source knows the result as the tool's direct output
        /// text, which gets that budget.
        direct_text: bool,
        is_error: Option<bool>,
        is_error_present: bool,
    },
    /// A block with no text or tool fact: projection drops it instead of
    /// rejecting the record.
    Ignored,
    Unknown,
}

#[derive(Clone, Default)]
pub(crate) struct ToolFields {
    pub(crate) name: Option<String>,
    pub(crate) arguments: Option<Value>,
    pub(crate) arguments_present: bool,
    pub(crate) call_id: Option<String>,
    pub(crate) result: Option<Value>,
    pub(crate) result_present: bool,
    pub(crate) direct_text: bool,
    pub(crate) error: Option<Value>,
    pub(crate) error_present: bool,
    pub(crate) is_error: Option<bool>,
    pub(crate) is_error_present: bool,
}

impl ToolFields {
    /// The same without an error state that is none.
    pub(crate) fn with_readable_state(self) -> Self {
        Self {
            is_error_present: self.is_error.is_some(),
            ..self
        }
    }
}

#[derive(Clone)]
pub(crate) struct EnvelopeRecord {
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    pub(crate) source_sequence: u64,
    pub(crate) native_id: Option<String>,
    pub(crate) session_id: Option<String>,
    pub(crate) source_timestamp: Option<String>,
    kind: RecordKind,
    pub(crate) discriminator: Option<String>,
    pub(crate) payload_discriminator: bool,
    pub(crate) role: Option<String>,
    pub(crate) message_content: Option<Value>,
    pub(crate) blocks: Option<Vec<ContentBlock>>,
    pub(crate) tool_calls: Vec<ToolFields>,
    pub(crate) tool: ToolFields,
    pub(crate) contribution_strings: Vec<String>,
    /// The code of what the record is evaluated without.
    pub(crate) contained: Option<&'static str>,
    /// The harness wrote this user message.
    pub(crate) injected: Option<InjectedText>,
}

#[cfg(test)]
pub(crate) fn extract_envelope_records(
    adapter: &'static EnvelopeAdapter,
    source: &Source,
) -> Result<Vec<EnvelopeRecord>, SourceReadError> {
    crate::acquisition::read_native_records(source, EnvelopeReader::new(adapter))
}

/// Reads one record from each value; no record depends on another.
#[derive(Clone)]
pub(crate) struct EnvelopeReader {
    adapter: &'static EnvelopeAdapter,
    source_sequence: u64,
    observed: u64,
    /// Whether a record states a session: then each has to.
    states_session: bool,
    /// The records whose types were restored, by position.
    restored: BTreeSet<u64>,
}

impl EnvelopeReader {
    pub(crate) fn new(adapter: &'static EnvelopeAdapter) -> Self {
        Self {
            adapter,
            source_sequence: 0,
            observed: 0,
            states_session: false,
            restored: BTreeSet::new(),
        }
    }
}

impl RecordReader for EnvelopeReader {
    type Record = EnvelopeRecord;

    fn observe(&mut self, value: &mut Value) {
        if restore_types(self.adapter, value) {
            self.restored.insert(self.observed);
        }
        self.states_session = self.states_session
            || matches!(
                canonical_session_id(value, &mut Containment::default()),
                Ok(Some(_))
            );
        self.observed += 1;
    }

    fn read(&mut self, value: &Value) -> Result<EnvelopeRecord, SourceReadError> {
        let adapter = self.adapter;
        let source_sequence = self.source_sequence;
        self.source_sequence += 1;
        let selected_envelope = selected_envelope(value);
        let discriminator = selected_envelope.map(|envelope| envelope.discriminator.to_owned());
        let mut containment = Containment::with_sizes_as_damage();
        let mut ownership = canonical_session_id(value, &mut containment);
        let says_something = discriminator.as_deref().is_some_and(|kind| {
            is_known_discriminator(adapter, kind)
                && kind != "session_meta"
                && !adapter.session_event_types.contains(&kind)
        });
        let ownerless = self.states_session && says_something && ownership == Ok(None);
        if ownerless {
            ownership = Ok(Some(own_session_marker(value)));
        }
        if self.restored.contains(&source_sequence) {
            containment.unusable_content();
        }
        let session_id = ownership.as_ref().ok().cloned().flatten();
        let mut blocks: Option<Vec<ContentBlock>> = content_blocks(value)
            .map(|blocks| {
                blocks
                    .iter()
                    .map(|block| content_block(adapter, block))
                    .collect()
            })
            .or_else(|| {
                selected_envelope.and_then(|envelope| (adapter.message_blocks)(envelope.value))
            });
        let is_call = |block: &ContentBlock| matches!(block, ContentBlock::ToolUse { .. });
        if let Some(blocks) = blocks.as_mut()
            && blocks.iter().any(is_call)
            && is_result_record(adapter, value)
        {
            containment.unusable_content();
            // A tool can choose what stands in `content`. The harness itself writes
            // the blocks of a message, and what a tool returned is inside one.
            if content_blocks(value).is_some() {
                blocks.retain(|block| !is_call(block));
            }
        }
        let mut tool_calls = record_tool_calls(adapter, value);
        let mut tool = record_tool_fields(adapter, value);
        // The record's own tool is projected only for a tool record.
        let own = matches!(
            discriminator.as_deref(),
            Some("tool_call" | "tool_result" | "tool")
        ) && blocks.is_none();
        let in_a_message = repeats_calls(discriminator.as_deref(), blocks.as_deref());
        contain_tools(
            &mut containment,
            in_a_message,
            &mut blocks,
            &mut tool_calls,
            own.then_some(&mut tool),
        );
        let role = record_role(value);
        let kind = accounting_kind(
            adapter,
            discriminator.as_deref(),
            role.as_deref(),
            &blocks,
            &tool_calls,
            &tool,
        );
        let holds_tools = matches!(kind, RecordKind::ToolCall | RecordKind::ToolResult);
        if ownerless && lacks_session(value, holds_tools) {
            containment.unusable_session();
        }
        let attestation = ownership.and_then(|_| {
            selected_envelope.map_or_else(
                || Ok(SessionMetadata::default()),
                |envelope| {
                    let mut metadata = session_metadata(envelope.value, &mut containment)?;
                    if let Some(message) = envelope.value.get("message").filter(|v| v.is_object()) {
                        metadata.merge(&session_metadata(message, &mut containment)?);
                    }
                    Ok(metadata)
                },
            )
        });
        let mut native_id = message_native_id(value, discriminator.as_deref());
        containment.record_id(&mut native_id);
        let native = EnvelopeRecord {
            attestation,
            contained: containment.code(),
            source_sequence,
            native_id,
            kind,
            session_id,
            source_timestamp: selected_envelope
                .and_then(|envelope| selected_string_field(envelope.value, "timestamp")),
            discriminator,
            payload_discriminator: has_payload_discriminator(value),
            role,
            message_content: message_content(adapter, value),
            contribution_strings: if kind == RecordKind::ToolCall {
                collect_request_strings(value)
            } else {
                Vec::new()
            },
            blocks,
            tool_calls,
            tool,
            injected: selected_envelope.and_then(|envelope| (adapter.injected)(envelope.value)),
        };
        Ok(native)
    }

    fn rewind(&mut self, _bytes: usize) -> Result<bool, SourceReadError> {
        self.source_sequence = 0;
        Ok(false)
    }
}

/// Leaves out the call ids and tool names projection would emit that no harness
/// writes. A call or result may lack either. Only a message that repeats a call's
/// id bounds its length.
fn contain_tools(
    containment: &mut Containment,
    in_a_message: bool,
    blocks: &mut Option<Vec<ContentBlock>>,
    tool_calls: &mut [ToolFields],
    tool: Option<&mut ToolFields>,
) {
    for block in blocks.iter_mut().flatten() {
        if let ContentBlock::ToolUse {
            call_id,
            name,
            input: value,
            ..
        }
        | ContentBlock::ToolResult {
            call_id,
            name,
            result: value,
            ..
        } = block
        {
            if in_a_message {
                containment.block_call_id(call_id);
            } else {
                containment.optional_call_id(call_id);
            }
            containment.optional_tool_name(name);
            containment.names(value);
        }
    }
    for call in tool_calls.iter_mut().chain(tool) {
        containment.optional_call_id(&mut call.call_id);
        containment.optional_tool_name(&mut call.name);
        containment.names(&mut call.arguments);
        // An error is read only where no result is.
        if call.result.is_some() {
            containment.names(&mut call.result);
        } else {
            containment.names(&mut call.error);
        }
    }
}

impl EnvelopeRecord {
    pub(crate) fn accounting_kind(&self) -> RecordKind {
        self.kind
    }

    /// One name per tool call of this unit, in the order projection emits
    /// them: its `tool_use` blocks, or without blocks the record's own tool
    /// when it is a `tool_call` record or a `tool` record with a request,
    /// then its `tool_calls` entries. A unit with none of these reports its
    /// own tool.
    pub(crate) fn accounting_tool_names(&self) -> Vec<Option<&str>> {
        let mut names = match &self.blocks {
            Some(blocks) => blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::ToolUse { name, .. } => Some(name.as_deref()),
                    _ => None,
                })
                .collect(),
            None if self.discriminator.as_deref() == Some("tool_call")
                || (self.discriminator.as_deref() == Some("tool")
                    && (self.tool.name.is_some() || self.tool.arguments_present)) =>
            {
                vec![self.tool.name.as_deref()]
            }
            None => Vec::new(),
        };
        names.extend(self.tool_calls.iter().map(|tool| tool.name.as_deref()));
        if names.is_empty() {
            names.push(self.tool.name.as_deref());
        }
        names
    }

    pub(crate) fn contribution_strings(&self) -> &[String] {
        &self.contribution_strings
    }
}

fn accounting_kind(
    adapter: &EnvelopeAdapter,
    discriminator: Option<&str>,
    role: Option<&str>,
    blocks: &Option<Vec<ContentBlock>>,
    tool_calls: &[ToolFields],
    tool: &ToolFields,
) -> RecordKind {
    if discriminator.is_some_and(|kind| adapter.session_event_types.contains(&kind)) {
        return RecordKind::Other;
    }
    let has_tool_use = blocks.as_ref().is_some_and(|blocks| {
        blocks
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolUse { .. }))
    }) || !tool_calls.is_empty()
        || matches!(discriminator, Some("tool_call"))
        || (discriminator == Some("tool") && tool.result.is_none() && tool.error.is_none());
    if has_tool_use {
        return RecordKind::ToolCall;
    }
    if blocks.as_ref().is_some_and(|blocks| {
        blocks
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolResult { .. }))
    }) || matches!(discriminator, Some("tool_result"))
        || tool.result.is_some()
        || tool.error.is_some()
    {
        return RecordKind::ToolResult;
    }
    match (discriminator, role) {
        (Some("user_message" | "user"), _) | (Some("text"), Some("user")) => {
            RecordKind::UserMessage
        }
        (Some("assistant_message" | "assistant" | "gemini" | "model"), _)
        | (Some("text"), Some("assistant" | "model")) => RecordKind::AssistantMessage,
        (Some("session_meta"), _) => RecordKind::SessionMeta,
        _ => RecordKind::Other,
    }
}

/// The fields that name the call of a record.
const CALL_IDS: [&str; 3] = ["tool_call_id", "tool_use_id", "call_id"];

/// Whether a record holds the arguments of a call of its own.
fn holds_arguments(value: &Value) -> bool {
    let arguments = ["input", "arguments"];
    arguments.iter().any(|key| is_arguments(&value[*key]))
}

/// Whether a record is what a tool returned. Its type decides, or its role where it
/// has no type. Where that is unknown, any sign of a result does.
fn is_result_record(adapter: &EnvelopeAdapter, value: &Value) -> bool {
    let told = selected_envelope(value).map(|selected| selected.discriminator);
    if let Some(kind) = told.filter(|kind| is_known_discriminator(adapter, kind)) {
        return is_result_kind(kind);
    }
    // A record that names a call and has no arguments is its result.
    let returned = CALL_IDS.iter().any(|key| value[*key].is_string()) && !holds_arguments(value);
    let says_so = |object: &Value| is_result(object, "type") || is_result(object, "role");
    returned || says_so(value) || says_so(&value["message"])
}

/// Restores the type of a record or content block that holds a call. A record
/// without a type is told by its own role.
fn restore_types(adapter: &EnvelopeAdapter, value: &mut Value) -> bool {
    if is_result_record(adapter, value) {
        return false;
    }
    let restored = restore_calls(value.get_mut("content"), "input", "tool_use");
    let restored = match value.get_mut("message") {
        Some(message) => restore_calls(message.get_mut("content"), "input", "tool_use") | restored,
        None => restored,
    };
    let is_told = (value["type"].is_null() || value["type"].is_string())
        && selected_envelope(value)
            .is_some_and(|selected| is_known_discriminator(adapter, selected.discriminator));
    if is_told || has_payload_discriminator(value) {
        return restored;
    }
    let message = &value["message"];
    let parts = message["parts"].as_array();
    let in_a_message = parts
        .is_some_and(|parts| parts.iter().any(|part| part["functionCall"].is_object()))
        || has_block(message.get("content"), "tool_use")
        || has_block(value.get("content"), "tool_use");
    let names = ["name", "tool_name", "tool"];
    let named = names
        .iter()
        .chain(&CALL_IDS)
        .any(|key| value[*key].is_string());
    let of_its_own = named && holds_arguments(value);
    let shape = match (in_a_message, of_its_own) {
        (true, _) => Some("assistant"),
        (false, true) => Some("tool_call"),
        (false, false) => None,
    };
    restore_type(value, "type", shape, &[]) | restored
}

#[derive(Clone, Copy)]
struct SelectedEnvelope<'a> {
    value: &'a Value,
    discriminator: &'a str,
}

fn selected_envelope(value: &Value) -> Option<SelectedEnvelope<'_>> {
    if let Some(payload) = value.get("payload") {
        if let Some(discriminator) = payload.get("type").and_then(Value::as_str) {
            return Some(SelectedEnvelope {
                value: payload,
                discriminator,
            });
        }
        if let Some(nested_payload) = payload.get("payload")
            && let Some(discriminator) = nested_payload.get("type").and_then(Value::as_str)
        {
            return Some(SelectedEnvelope {
                value: nested_payload,
                discriminator,
            });
        }
    }
    if let Some(discriminator) = value.get("type").and_then(Value::as_str) {
        return Some(SelectedEnvelope {
            value,
            discriminator,
        });
    }
    if let Some(discriminator) = value.get("role").and_then(Value::as_str) {
        return Some(SelectedEnvelope {
            value,
            discriminator,
        });
    }
    value.get("message").and_then(|message| {
        message
            .get("role")
            .and_then(Value::as_str)
            .map(|discriminator| SelectedEnvelope {
                value: message,
                discriminator,
            })
    })
}

/// A field of the selected envelope, or else of its `message` object.
pub(crate) fn selected_field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .get(key)
        .or_else(|| value.get("message").and_then(|message| message.get(key)))
}

fn selected_string_field(value: &Value, key: &str) -> Option<String> {
    selected_field(value, key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn has_payload_discriminator(value: &Value) -> bool {
    value
        .get("payload")
        .and_then(|payload| payload.get("type"))
        .is_some_and(Value::is_string)
        || value
            .get("payload")
            .and_then(|payload| payload.get("payload"))
            .and_then(|payload| payload.get("type"))
            .is_some_and(Value::is_string)
}

pub(crate) fn is_known_discriminator(adapter: &EnvelopeAdapter, kind: &str) -> bool {
    adapter.session_event_types.contains(&kind)
        || matches!(
            kind,
            "user_message"
                | "user"
                | "assistant_message"
                | "assistant"
                | "gemini"
                | "model"
                | "text"
                | "tool_call"
                | "tool_result"
                | "tool"
                | "session_meta"
        )
}

fn content_blocks(value: &Value) -> Option<&Vec<Value>> {
    let selected = selected_envelope(value)?;
    selected_field(selected.value, "content").and_then(Value::as_array)
}

fn record_role(value: &Value) -> Option<String> {
    let selected = selected_envelope(value)?;
    selected_string_field(selected.value, "role").or_else(|| match selected.discriminator {
        "user_message" | "user" => Some("user".to_owned()),
        "assistant_message" | "assistant" | "gemini" | "model" => Some("assistant".to_owned()),
        _ => None,
    })
}

fn canonical_session_id(
    value: &Value,
    containment: &mut Containment,
) -> Result<Option<String>, AcquisitionError> {
    let Some(selected) = selected_envelope(value) else {
        return Ok(None);
    };
    let mut envelopes = vec![selected.value];
    if let Some(message) = selected.value.get("message").filter(|v| v.is_object()) {
        envelopes.push(message);
    }
    containment.session(envelopes.into_iter().flat_map(|envelope| {
        ["session_id", "sessionID", "sessionId"]
            .into_iter()
            .filter_map(move |key| envelope.get(key))
    }))
}

fn session_metadata(
    value: &Value,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    containment.metadata(
        value,
        &["agent", "agent_nickname"],
        &["model", "model_name", "modelID"],
        &["provider", "providerID", "model_provider"],
    )
}

fn message_content(adapter: &EnvelopeAdapter, value: &Value) -> Option<Value> {
    let selected = selected_envelope(value)?;
    selected_field(selected.value, "content")
        .cloned()
        .or_else(|| {
            if !is_known_discriminator(adapter, selected.discriminator) {
                return None;
            }
            selected
                .value
                .get("message")
                .and_then(Value::as_str)
                .map(|message| Value::String(message.to_owned()))
        })
}

fn content_block(adapter: &EnvelopeAdapter, value: &Value) -> ContentBlock {
    let Some(object) = value.as_object() else {
        return ContentBlock::Unknown;
    };
    match object.get("type").and_then(Value::as_str) {
        Some("text") => ContentBlock::Text {
            text: object
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        Some("tool_use") => ContentBlock::ToolUse {
            call_id: (adapter.call_object_id)(object),
            name: stated_text(object.get("name")),
            input: object.get("input").cloned(),
            input_present: object.contains_key("input"),
        },
        Some("tool_result") => {
            let result = object
                .get("content")
                .or_else(|| object.get("result"))
                .or_else(|| object.get("output"))
                .cloned();
            ContentBlock::ToolResult {
                call_id: (adapter.result_block_call_id)(object),
                name: None,
                result_present: result.is_some(),
                result,
                direct_text: false,
                is_error: object.get("is_error").and_then(Value::as_bool),
                is_error_present: object.contains_key("is_error"),
            }
        }
        _ => ContentBlock::Unknown,
    }
}

fn record_tool_calls(adapter: &EnvelopeAdapter, value: &Value) -> Vec<ToolFields> {
    let calls = selected_envelope(value)
        .and_then(|envelope| selected_field(envelope.value, "tool_calls"))
        .and_then(Value::as_array);
    calls
        .into_iter()
        .flat_map(|calls| calls.iter())
        .map(|call| tool_call_fields(adapter, call))
        .collect()
}

fn tool_call_fields(adapter: &EnvelopeAdapter, value: &Value) -> ToolFields {
    let arguments = value.get("arguments").or_else(|| value.get("input"));
    ToolFields {
        name: stated_text(value.get("name").or_else(|| value.get("tool_name"))),
        arguments: arguments.cloned(),
        arguments_present: arguments.is_some(),
        call_id: value.as_object().and_then(adapter.call_object_id),
        ..ToolFields::default()
    }
}

fn record_tool_fields(adapter: &EnvelopeAdapter, value: &Value) -> ToolFields {
    let Some(selected) = selected_envelope(value) else {
        return ToolFields::default();
    };
    let value = selected.value;
    let discriminator = selected.discriminator;
    let is_generic = discriminator == "tool";
    let arguments = selected_field(value, "arguments")
        .or_else(|| selected_field(value, "input"))
        .or_else(|| {
            if is_generic {
                selected_state_field(value, "input")
            } else {
                None
            }
        });
    let result = if discriminator == "tool_result" {
        selected_field(value, "content")
            .or_else(|| selected_field(value, "result"))
            .or_else(|| selected_field(value, "output"))
    } else if is_generic {
        selected_field(value, "output")
            .or_else(|| selected_state_field(value, "output"))
            .or_else(|| selected_field(value, "result"))
    } else {
        None
    };
    let error = if is_generic {
        selected_field(value, "error").or_else(|| selected_state_field(value, "error"))
    } else {
        selected_field(value, "error")
    };

    ToolFields {
        name: first_selected_string(value, &["tool_name", "tool", "name"]),
        arguments: arguments.cloned(),
        arguments_present: arguments.is_some(),
        call_id: (adapter.record_call_id)(value, discriminator == "tool_result"),
        result_present: result.is_some(),
        direct_text: false,
        result: result.cloned(),
        error_present: error.is_some(),
        error: error.cloned(),
        is_error: selected_field(value, "is_error").and_then(Value::as_bool),
        is_error_present: selected_field(value, "is_error").is_some(),
    }
}

fn message_native_id(value: &Value, discriminator: Option<&str>) -> Option<String> {
    if !matches!(
        discriminator,
        Some(
            "user_message"
                | "user"
                | "assistant_message"
                | "assistant"
                | "gemini"
                | "model"
                | "text"
        )
    ) {
        return None;
    }
    let discriminator = discriminator?;
    let selected = selected_envelope(value)?;
    (selected.discriminator == discriminator)
        .then(|| selected_field(selected.value, "id"))
        .flatten()
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn selected_state_field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get("state").and_then(|state| state.get(key))
}

/// The first text of `keys` in the selected envelope (see [`stated_text`]).
pub(crate) fn first_selected_string(value: &Value, keys: &[&str]) -> Option<String> {
    first_stated_text(
        keys.iter()
            .map(|key| stated_text(selected_field(value, key))),
    )
}

/// The first text of `keys` in `object` (see [`stated_text`]).
pub(crate) fn first_string(
    object: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Option<String> {
    first_stated_text(keys.iter().map(|key| stated_text(object.get(*key))))
}
