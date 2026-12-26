//! What Qwen Code's JSONL adds to the shared envelope-record interpreter
//! (`sources::envelope`): Gemini `parts`, `system` session events and its
//! call-ID keys. A known schema failure is terminal; there is no fallback
//! parser.

use serde_json::{Map, Value};
use telltale_schema::clients::NativeSource;

use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{first_stated_text, stated_text};
use crate::sources::envelope::EnvelopeAdapter;
use crate::sources::envelope::native::{ContentBlock, first_selected_string, first_string};

pub(crate) const ADAPTER: EnvelopeAdapter = EnvelopeAdapter {
    identity: NativeSource::QWEN_PROJECTS,
    tools: super::tools::TOOLS,
    // A `system` ChatRecord is an append-only session event (compression
    // checkpoint, telemetry, slash command, ...), not a turn.
    session_event_types: &["system"],
    message_blocks: gemini_blocks,
    record_call_id,
    call_object_id,
    result_block_call_id: |block| first_string(block, CALL_ID_KEYS),
    result_part_call_id_key: "tool_call_id",
    injected,
    attributes_message_bounds: true,
};

/// A user record Qwen Code wrote: a notification, a scheduled or goal prompt,
/// or another agent's message. Its `ChatRecord` says so in `provenance`, and
/// in `subtype` where an older version wrote no provenance. A `subtype` that
/// says the user wrote it contradicts such a provenance, and leaves no label.
fn injected(record: &Value) -> Option<InjectedText> {
    let field = |key| record.get(key).and_then(Value::as_str);
    let harness = match field("provenance") {
        Some(provenance) => {
            matches!(
                provenance,
                "system" | "goal_control" | "goal_runtime" | "external_agent"
            ) && field("subtype") != Some("mid_turn_user_message")
        }
        None => matches!(
            field("subtype"),
            Some("notification" | "cron" | "goal_runtime" | "agent_message" | "agent_mention")
        ),
    };
    (field("type") == Some("user") && harness).then_some(InjectedText::Marked)
}

/// Explicit call-ID keys in precedence order. A bare `id` is not one of them:
/// on a record it is the message's native ID.
const CALL_ID_KEYS: &[&str] = &[
    "tool_call_id",
    "call_id",
    "callID",
    "callId",
    "toolCallId",
    "tool_use_id",
];

fn record_call_id(envelope: &Value, _result: bool) -> Option<String> {
    let result = envelope.get("tool_result").and_then(Value::as_object);
    first_stated_text([
        first_selected_string(envelope, CALL_ID_KEYS),
        result.and_then(|result| first_string(result, CALL_ID_KEYS)),
    ])
}

/// A call object's own `id` is its call ID only when no explicit key is set.
fn call_object_id(call: &Map<String, Value>) -> Option<String> {
    first_stated_text([
        first_string(call, CALL_ID_KEYS),
        first_string(call, &["id"]),
    ])
}

/// Gemini `Content.parts` of a current ChatRecord (`message: {role, parts}`).
/// Read only when the record has no `content` array.
fn gemini_blocks(envelope: &Value) -> Option<Vec<ContentBlock>> {
    let parts = envelope
        .get("message")
        .filter(|message| message.is_object())?
        .get("parts")?
        .as_array()?;
    Some(parts.iter().map(gemini_part_block).collect())
}

/// The direct text of a `functionResponse`, whose `response` Qwen Code writes as an
/// object with one member: `output` for a result or `error` for a failure
/// (`createFunctionResponsePart` and `createErrorResponse` in
/// `core/src/core/coreToolScheduler.ts` at the pinned commit). Any other
/// response is a structured result, a bare string included.
fn response_text(response: &Value) -> Option<&Value> {
    response
        .as_object()
        .filter(|members| members.len() == 1)
        .and_then(|members| members.get("output").or_else(|| members.get("error")))
        .filter(|text| text.is_string())
}

/// One Gemini `Part`. A part has no `type`; its kind is the one data field it
/// carries. A part with none of the known fields is `Unknown`, never guessed.
/// A `thought` part or an inline/file media part carries no text or tool fact
/// and is `Ignored`.
fn gemini_part_block(value: &Value) -> ContentBlock {
    let Some(object) = value.as_object() else {
        return ContentBlock::Unknown;
    };
    let string = |object: &Map<String, Value>, key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    if object.get("thought").and_then(Value::as_bool) == Some(true) {
        return ContentBlock::Ignored;
    }
    if let Some(call) = object.get("functionCall") {
        let Some(call) = call.as_object() else {
            return ContentBlock::Unknown;
        };
        return ContentBlock::ToolUse {
            call_id: stated_text(call.get("id")),
            name: stated_text(call.get("name")),
            input: call.get("args").cloned(),
            input_present: call.contains_key("args"),
        };
    }
    if let Some(response) = object.get("functionResponse") {
        let Some(response) = response.as_object() else {
            return ContentBlock::Unknown;
        };
        let result = response.get("response");
        let text = result.and_then(response_text);
        return ContentBlock::ToolResult {
            call_id: stated_text(response.get("id")),
            name: stated_text(response.get("name")),
            result_present: result.is_some(),
            direct_text: text.is_some(),
            result: text.or(result).cloned(),
            is_error: None,
            is_error_present: false,
        };
    }
    if object.contains_key("text") {
        return ContentBlock::Text {
            text: string(object, "text"),
        };
    }
    if object.contains_key("inlineData") || object.contains_key("fileData") {
        return ContentBlock::Ignored;
    }
    ContentBlock::Unknown
}
