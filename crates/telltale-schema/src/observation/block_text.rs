//! What a call keeps of a result's block text when part of the list is left out, for the
//! rules, and whether that may be shown: a kept text can hold the value of a secret whose
//! name went with the text left out.

use std::collections::{BTreeMap, BTreeSet};

use super::JsonValue;
use super::value::{TOOL_RESULT_MAX_TEXT_BYTES, escaped_string_bytes, nfc};
use crate::event::{
    MAX_MULTILINE_INPUT_BYTES, NamedValues, REPLACEMENT_MARKERS, SamePlace, redact_multiline_full,
};

/// Texts that do not fit one end of a list passes over before it stops there.
const MAX_PASSED_OVER: usize = 16;
/// The longest list whose texts from the end have half of the room. Of a longer one the
/// texts from the start have all that they fill.
pub(super) const SHARED_BYTES: usize = 1024 * 1024;

/// The texts of a list's content blocks that hold any, by block index.
pub(super) fn texts_of(blocks: &[serde_json::Value]) -> BTreeMap<usize, String> {
    let texts = blocks.iter().enumerate().filter_map(|(index, block)| {
        let text = JsonValue::source_content_block_text(block)?;
        (!text.is_empty()).then(|| (index, nfc(text)))
    });
    texts.collect()
}

/// Text of a list's content blocks for a result that is replaced whole, joined
/// by newlines as text rules read a list, within the direct text bound and
/// `room` encoded bytes. See
/// [`ToolObservation::with_result_text_of`](super::ToolObservation::with_result_text_of)
/// for which texts are kept. Both ends have room where the list is not over `shared`.
pub(super) fn kept_text(
    blocks: &[serde_json::Value],
    room: usize,
    shared: usize,
) -> Option<(BTreeSet<usize>, JsonValue)> {
    let texts = texts_of(blocks);
    let mut kept = BTreeSet::new();
    let mut room = room;
    let mut bytes = TOOL_RESULT_MAX_TEXT_BYTES;
    let total = texts.values().map(|text| text.len() + 1).sum::<usize>();
    // Half is left to the texts from the end.
    let half = match total <= shared {
        true => (room / 2, bytes / 2),
        false => (0, 0),
    };
    let mut keep = |order: &mut dyn Iterator<Item = (&usize, &String)>, left: (usize, usize)| {
        let mut passed_over = 0;
        for (index, text) in order {
            if kept.contains(index) {
                continue;
            }
            // A text's quotes stand for the encoded newline after it, or the
            // string's own.
            let encoded = escaped_string_bytes(text);
            if text.len() < bytes.saturating_sub(left.1) && encoded <= room.saturating_sub(left.0) {
                bytes -= text.len() + 1;
                room -= encoded;
                kept.insert(*index);
                continue;
            }
            passed_over += 1;
            if passed_over == MAX_PASSED_OVER {
                break;
            }
        }
    };
    keep(&mut texts.iter(), half);
    keep(&mut texts.iter().rev(), (0, 0));
    let held = kept.iter().map(|index| texts[index].as_str());
    let text = held.collect::<Vec<_>>().join("\n");
    (!kept.is_empty()).then_some((kept, JsonValue::String(text)))
}

/// The most stretches of redacted text that may lack something without a marker for it,
/// as a URL lacks its credentials. Each is looked for in all the text that is left.
const MAX_REWRITTEN: usize = 64;

/// Whether the `kept` texts of a list may be shown without the others: whether redaction
/// surely shows of the complete list all that it can show of them alone. It does not know
/// where what it leaves stood, so a letter or digit counts as shown alone wherever it can
/// have been, and as shown in the list only where it must have been. Whatever is not
/// known answers no: a reading that was not finished, and a list longer than redaction
/// reads.
///
/// The rules read the kept texts either way.
pub(super) fn reads_alike(blocks: &[serde_json::Value], kept: &BTreeSet<usize>) -> bool {
    let texts = blocks.iter().map(JsonValue::source_content_block_text);
    let texts = texts.flatten().filter(|text| !text.is_empty());
    let (count, bytes) = texts.fold((0, 0), |(count, bytes), text| {
        (count + 1, bytes + text.len() + 1)
    });
    if kept.is_empty() || kept.len() == count {
        return true;
    }
    if bytes > MAX_MULTILINE_INPUT_BYTES {
        return false;
    }
    let (mut whole, mut part) = (String::new(), String::new());
    let mut places = Vec::with_capacity(kept.len());
    for (index, text) in texts_of(blocks) {
        if kept.contains(&index) {
            let in_whole = whole.len()..whole.len() + text.len();
            let in_part = part.len();
            places.push(SamePlace { in_whole, in_part });
            part.push_str(&text);
            part.push('\n');
        }
        whole.push_str(&text);
        whole.push('\n');
    }
    part.pop();
    whole.pop();
    if !NamedValues::of(&whole).are_told_by(&part, &places) {
        return false;
    }
    let Some([_, shown]) = shown_places(&whole) else {
        return false;
    };
    let Some([can_show, _]) = shown_places(&part) else {
        return false;
    };
    places.iter().all(|SamePlace { in_whole, in_part }| {
        let bytes = whole.as_bytes()[in_whole.clone()].iter().enumerate();
        let mut bytes = bytes.filter(|(_, byte)| byte.is_ascii_alphanumeric() || !byte.is_ascii());
        bytes.all(|(at, _)| shown[in_whole.start + at] || !can_show[in_part + at])
    })
}

/// Which bytes of `text` redaction can have left, and which it must have. `None` where it
/// did not read all of it, or left what cannot be found there.
fn shown_places(text: &str) -> Option<[Vec<bool>; 2]> {
    let (redacted, left_out) = redact_multiline_full(text);
    if left_out {
        return None;
    }
    // Redaction also changes blanks, so they are not compared.
    let is_visible = |c: &char| !c.is_whitespace();
    let mut visible = String::with_capacity(text.len());
    let mut at = Vec::with_capacity(text.len());
    for (start, c) in text.char_indices().filter(|(_, c)| is_visible(c)) {
        visible.push(c);
        at.extend(start..start + c.len_utf8());
    }
    let mut stretches = vec![redacted.as_str()];
    for marker in REPLACEMENT_MARKERS {
        let parts = stretches.into_iter().flat_map(|text| text.split(marker));
        stretches = parts.collect();
    }
    let lines = stretches.into_iter().flat_map(str::lines);
    // Each stretch where it is first found after the one before it.
    let mut first = Vec::new();
    let mut end = 0;
    let mut rewritten = 0;
    for line in lines {
        let line = line.chars().filter(is_visible).collect::<String>();
        if line.is_empty() {
            continue;
        }
        if let Some(found) = visible[end..].find(&line) {
            let start = end + found;
            end = start + line.len();
            first.push((start, line));
            continue;
        }
        rewritten += 1;
        if rewritten > MAX_REWRITTEN {
            return None;
        }
        for piece in line.split_inclusive(|c| "/?=&[]#,".contains(c)) {
            let start = end + visible[end..].find(piece)?;
            end = start + piece.len();
            first.push((start, piece.to_owned()));
        }
    }
    // And where it is last found before the one after it.
    let [mut can, mut must] = [vec![false; text.len()], vec![false; text.len()]];
    let mut before = visible.len();
    let mut open = visible.len();
    for (start, stretch) in first.iter().rev() {
        let last = visible[..before].rfind(stretch.as_str())?;
        let end = last + stretch.len();
        for at in &at[*start..end.min(open).max(*start)] {
            can[*at] = true;
        }
        for at in at.get(last..start + stretch.len()).unwrap_or_default() {
            must[*at] = true;
        }
        open = open.min(*start);
        before = last;
    }
    Some([can, must])
}

/// Whether the block of a converted list at `index` still has its text.
fn holds_text(converted: &[JsonValue], index: usize) -> bool {
    let block = converted.get(index);
    block.is_some_and(|block| {
        block
            .content_block_text()
            .is_some_and(|text| !text.is_empty())
    })
}

/// The blocks of a converted list that still have a text.
pub(super) fn held(converted: &[JsonValue]) -> BTreeSet<usize> {
    let indexes = 0..converted.len();
    indexes
        .filter(|index| holds_text(converted, *index))
        .collect()
}
