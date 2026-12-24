//! What OpenClaw's older JSONL transcripts set on the shared envelope-record
//! interpreter (`sources::envelope`): only their call-ID keys. A known schema
//! failure is terminal; there is no fallback parser.

use serde_json::{Map, Value};
use telltale_schema::clients::NativeSource;

use crate::acquisition::{first_stated_text, stated_text};
use crate::sources::envelope::EnvelopeAdapter;
use crate::sources::envelope::native::{first_selected_string, first_string, selected_field};

pub(crate) const ADAPTER: EnvelopeAdapter = EnvelopeAdapter {
    identity: NativeSource::OPENCLAW_AGENTS,
    tools: super::tools::TOOLS,
    session_event_types: &[],
    message_blocks: |_| None,
    record_call_id,
    call_object_id: |call| first_string(call, CALL_ID_KEYS),
    result_block_call_id: |block| first_string(block, RESULT_CALL_ID_KEYS),
    result_part_call_id_key: "tool_use_id",
    injected: |_| None,
    attributes_message_bounds: false,
};

/// Call-ID keys of a tool request in precedence order: its own `id` first.
const CALL_ID_KEYS: &[&str] = &[
    "id",
    "tool_call_id",
    "tool_use_id",
    "call_id",
    "callID",
    "callId",
    "toolCallId",
];

/// Call-ID keys of a tool result: a result's `id` is never its call's.
const RESULT_CALL_ID_KEYS: &[&str] = &[
    "tool_call_id",
    "tool_use_id",
    "call_id",
    "callID",
    "callId",
    "toolCallId",
];

fn record_call_id(envelope: &Value, result: bool) -> Option<String> {
    let nested = |keys| {
        envelope
            .get("tool_result")
            .and_then(Value::as_object)
            .and_then(|object: &Map<String, Value>| first_string(object, keys))
    };
    if result {
        // The first key present decides, even when its value is not a string.
        let own = RESULT_CALL_ID_KEYS
            .iter()
            .find_map(|key| selected_field(envelope, key));
        first_stated_text([stated_text(own), nested(RESULT_CALL_ID_KEYS)])
    } else {
        first_stated_text([
            first_selected_string(envelope, CALL_ID_KEYS),
            nested(CALL_ID_KEYS),
        ])
    }
}
