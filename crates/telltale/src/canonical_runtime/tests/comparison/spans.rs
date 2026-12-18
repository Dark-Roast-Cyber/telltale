//! Where the tokenizer classified spans of a content string.

use std::ops::Range;

use telltale_detect::v2::tokenization::CompiledTokenization;

use super::run::{acquire, claude_source, wrap};

/// `text` as `compiled` tokenizes it in a shell command argument, or `None`
/// where it is not kept as one string there (bounded or withheld).
pub(super) fn tokenized_text(text: &str, compiled: &CompiledTokenization) -> Option<String> {
    use telltale_schema::observation::{JsonValue, ObservationBody};
    let dir = tempfile::tempdir().ok()?;
    let source = claude_source(dir.path(), &wrap("shell_command", text));
    let (batch, _) = acquire(&source).ok()?;
    let tokenized = telltale_schema::tokenization::tokenize(
        &batch.observations,
        compiled.config(),
        &mut |_| Ok::<_, ()>(()),
    )
    .ok()?;
    tokenized.observations.iter().find_map(|observation| {
        let ObservationBody::Tool(tool) = observation.body() else {
            return None;
        };
        let Some(JsonValue::Object(members)) = tool.arguments() else {
            return None;
        };
        match members.get("command") {
            Some(JsonValue::String(command)) => Some(command.clone()),
            _ => None,
        }
    })
}

/// The byte ranges of `raw` each slot character of `tokenized` replaced,
/// found by matching the literal text between slots in order.
pub(super) fn classified_spans(raw: &str, tokenized: &str) -> Vec<Range<usize>> {
    let pieces: Vec<&str> = tokenized
        .split(telltale_schema::tokenization::is_slot_char)
        .collect();
    let mut spans = Vec::new();
    if !raw.starts_with(pieces[0]) {
        return spans;
    }
    let mut at = pieces[0].len();
    for (index, piece) in pieces.iter().enumerate().skip(1) {
        let end = if index == pieces.len() - 1 {
            raw.len().checked_sub(piece.len()).filter(|end| *end > at)
        } else {
            raw.get(at + 1..)
                .and_then(|rest| rest.find(piece))
                .map(|found| at + 1 + found)
        };
        let Some(end) = end else {
            return spans;
        };
        spans.push(at..end);
        at = end + piece.len();
    }
    spans
}
