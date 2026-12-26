//! Which user records Claude Code wrote itself: skill and command expansions,
//! caveats and compaction summaries. A transcript labels them; detection never
//! reads the label.

use serde_json::Value;

use crate::acquisition::transcript::{InjectedText, holds_all_text, wrapped};

/// Whole messages the Claude Agent SDK skips when it looks for a session's
/// first prompt (`_internal/sessions.py`, 0.2.204). Command output is not
/// listed: it is a tool result.
const FRAGMENTS: &[(&str, &str)] = &[
    ("<session-start-hook>", "</session-start-hook>"),
    ("<tick>", "</tick>"),
    ("<ide_opened_file>", "</ide_opened_file>"),
    ("<ide_selection>", "</ide_selection>"),
    ("[Request interrupted by user", "]"),
];

/// Whether Claude Code wrote the user record `value`: it marks the record, or
/// the text has one of the forms above. A slash command stays the user's.
pub(super) fn injected(value: &Value) -> Option<InjectedText> {
    if value.get("type").and_then(Value::as_str) != Some("user") {
        return None;
    }
    if ["isMeta", "isCompactSummary"]
        .iter()
        .any(|key| value.get(key).and_then(Value::as_bool) == Some(true))
    {
        return Some(InjectedText::Marked);
    }
    match value.get("message")?.get("content")? {
        Value::String(text) => is_fragment(text),
        Value::Array(content) => holds_all_text(content, is_fragment),
        _ => false,
    }
    .then_some(InjectedText::TextForm)
}

fn is_fragment(text: &str) -> bool {
    FRAGMENTS
        .iter()
        .any(|(start, end)| wrapped(text, start, end))
}
