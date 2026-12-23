//! Envelope-record JSONL: the one native interpreter behind the sources whose
//! lines are a typed record envelope (`type`, optional `payload`, `message`,
//! `content` blocks, `tool_calls` and tool fields).
//!
//! `native` reads a line into an [`native::EnvelopeRecord`] and `canonical`
//! maps records to Canonical Observation v2. Both handle the record shapes
//! shared by the two sources. Each source declares its extraction and
//! attribution differences in its [`EnvelopeAdapter`].

use serde_json::{Map, Value};
use telltale_schema::clients::NativeSource;

use crate::acquisition::transcript::InjectedText;

pub(crate) mod canonical;
pub(crate) mod native;

pub(crate) struct EnvelopeAdapter {
    /// The exact identity observations are attributed to.
    pub(crate) identity: NativeSource,
    pub(crate) tools: &'static [crate::tool_operation::ToolSpec],
    /// Record types that are session events, not turns: known, accounted as
    /// other records and never projected. Never list `session_meta` here:
    /// every adapter already knows it, accounts it as session metadata and
    /// never projects it.
    pub(crate) session_event_types: &'static [&'static str],
    /// Blocks of a record with no `content` array, read from the selected
    /// envelope. `None` leaves the record without blocks.
    pub(crate) message_blocks: fn(&Value) -> Option<Vec<native::ContentBlock>>,
    /// Call ID of a tool record, read from the selected envelope; `true` for
    /// a `tool_result` record. Keys and their precedence are the harness's.
    pub(crate) record_call_id: fn(&Value, bool) -> Option<String>,
    /// Call ID of a `tool_use` block or a `tool_calls` entry.
    pub(crate) call_object_id: fn(&Map<String, Value>) -> Option<String>,
    /// Call ID of a `tool_result` block.
    pub(crate) result_block_call_id: fn(&Map<String, Value>) -> Option<String>,
    /// Key that carries the call ID in a tool-result content part.
    pub(crate) result_part_call_id_key: &'static str,
    /// Whether the harness marked a whole record as its own text in the user
    /// role.
    pub(crate) injected: fn(&Value) -> Option<InjectedText>,
    /// Whether a bound failure in message content names its field category.
    pub(crate) attributes_message_bounds: bool,
}

#[cfg(test)]
pub(crate) mod tests;
