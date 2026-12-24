//! What a call keeps of a result's block text when part of the list is left out,
//! and what it withholds beside the part left out: a kept text can hold the
//! value of a secret whose name went with the text before it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::JsonValue;
use super::value::{TOOL_RESULT_MAX_TEXT_BYTES, escaped_string_bytes, nfc};
use crate::event::{
    REDACTED_SECRET, floor_char_boundary, private_key_ranges, redact_multiline_full,
};

/// Texts that do not fit one end of a list passes over before it stops there.
const MAX_PASSED_OVER: usize = 16;
/// Bytes the redactor reads on each side of a cut: as far as it looks from an
/// object's value for the member that names it (4,096), and that member.
const CUT_CONTEXT_BYTES: usize = 5_120;
/// The same where it cannot read that much without leaving text out: both sides
/// and the newline between them are one of its chunks.
const MIN_CUT_CONTEXT_BYTES: usize = 2_000;
/// Texts of one run checked in a row before the rest of it is withheld.
const MAX_WITHHELD_IN_A_ROW: usize = 16;

/// The texts of a list's content blocks that hold any, by block index.
fn texts_of(blocks: &[serde_json::Value]) -> BTreeMap<usize, String> {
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
/// for which texts are kept.
pub(super) fn kept_text(blocks: &[serde_json::Value], room: usize) -> Option<JsonValue> {
    let texts = texts_of(blocks);
    let mut kept = BTreeSet::new();
    let mut room = room;
    let mut bytes = TOOL_RESULT_MAX_TEXT_BYTES;
    let half = (room / 2, bytes / 2);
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
    // Half is left to the texts from the end.
    keep(&mut texts.iter(), half);
    keep(&mut texts.iter().rev(), (0, 0));
    for index in beside_a_cut(&texts, &kept) {
        kept.remove(&index);
    }
    let kept = kept.iter().map(|index| texts[index].as_str());
    let kept = kept.collect::<Vec<_>>();
    (!kept.is_empty()).then(|| JsonValue::String(kept.join("\n")))
}

/// The blocks of a converted list whose text is to be withheld because the
/// conversion left out a text beside it.
pub(super) fn withheld(converted: &[JsonValue], blocks: &[serde_json::Value]) -> Vec<usize> {
    let holds = |index: &usize| {
        let block = converted.get(*index);
        block.is_some_and(|block| block.content_block_text().is_some())
    };
    let texts = blocks.iter().map(JsonValue::source_content_block_text);
    let left_out = texts
        .enumerate()
        .any(|(index, text)| text.is_some_and(|text| !text.is_empty()) && !holds(&index));
    if !left_out {
        return Vec::new();
    }
    let texts = texts_of(blocks);
    let kept = texts.keys().copied().filter(holds).collect();
    beside_a_cut(&texts, &kept)
}

/// The `kept` texts that redaction reads otherwise with the omitted text beside
/// them than without it. That is decided on the complete list, by the redactor.
fn beside_a_cut(texts: &BTreeMap<usize, String>, kept: &BTreeSet<usize>) -> Vec<usize> {
    if kept.len() == texts.len() {
        return Vec::new();
    }
    let indexes = texts.keys().copied().collect::<Vec<_>>();
    let mut complete = String::new();
    let mut places = Vec::with_capacity(texts.len());
    for text in texts.values() {
        if !places.is_empty() {
            complete.push('\n');
        }
        places.push(complete.len()..complete.len() + text.len());
        complete.push_str(text);
    }
    let mut kept = indexes
        .iter()
        .map(|index| kept.contains(index))
        .collect::<Vec<_>>();
    let shown = kept.clone();
    // A private key is read as one however long it is.
    for key in private_key_ranges(&complete) {
        let first = places.partition_point(|place| place.end <= key.start);
        let last = places.partition_point(|place| place.start < key.end);
        if kept[first..last].iter().any(|kept| !kept) {
            kept[first..last].fill(false);
        }
    }
    // A run that loses its first text has a new one beside the cut.
    let mut start = 0;
    while start < kept.len() {
        if !kept[start] {
            start += 1;
            continue;
        }
        let run_end = |kept: &[bool]| {
            let rest = kept[start..].iter().position(|kept| !kept);
            rest.map_or(kept.len(), |length| start + length)
        };
        let end = run_end(&kept);
        let mut run = start..end;
        let mut checked = 0;
        while !run.is_empty() && run.start > 0 {
            if checked == MAX_WITHHELD_IN_A_ROW {
                run.start = run.end;
            } else if changed_by_text_before(&complete, &places, &run) {
                run.start += 1;
                checked += 1;
            } else {
                break;
            }
        }
        checked = 0;
        while !run.is_empty() && run.end < kept.len() {
            if checked == MAX_WITHHELD_IN_A_ROW {
                run.end = run.start;
            } else if changed_by_text_after(&complete, &places, &run) {
                run.end -= 1;
                checked += 1;
            } else {
                break;
            }
        }
        kept[start..run.start].fill(false);
        kept[run.end..end].fill(false);
        start = end;
    }
    let withheld = shown.iter().zip(&kept).zip(indexes);
    withheld
        .filter_map(|((shown, kept), index)| (*shown && !kept).then_some(index))
        .collect()
}

/// Whether the redactor reads the start of a run of texts otherwise after the
/// text before it.
fn changed_by_text_before(complete: &str, places: &[Range<usize>], run: &Range<usize>) -> bool {
    let start = places[run.start].start;
    let end = places[run.end - 1].end;
    let (kept, beside) = read_beside_a_cut(|bytes| {
        let from = floor_char_boundary(complete, start.saturating_sub(bytes));
        let to = floor_char_boundary(complete, end.min(start + bytes));
        (&complete[start..to], &complete[from..to])
    });
    !beside.ends_with(kept.trim_start())
}

/// Whether the redactor reads the end of a run of texts otherwise before the
/// text after it.
fn changed_by_text_after(complete: &str, places: &[Range<usize>], run: &Range<usize>) -> bool {
    let start = places[run.start].start;
    let end = places[run.end - 1].end;
    let (kept, beside) = read_beside_a_cut(|bytes| {
        let from = floor_char_boundary(complete, start.max(end.saturating_sub(bytes)));
        let to = floor_char_boundary(complete, complete.len().min(end + bytes));
        (&complete[from..end], &complete[from..to])
    });
    // A name at the end has a marker for its empty value when it is read alone.
    let kept = kept.trim_end();
    !beside.starts_with(kept.strip_suffix(REDACTED_SECRET).unwrap_or(kept))
}

/// What redaction leaves of the two texts `sides` gives for a number of bytes on
/// each side of a cut: the kept side, and both. Of a text it cannot divide, the
/// redactor leaves out more than it hides, so less is read then.
fn read_beside_a_cut<'a>(sides: impl Fn(usize) -> (&'a str, &'a str)) -> (String, String) {
    let mut bytes = CUT_CONTEXT_BYTES;
    loop {
        let (kept, both) = sides(bytes);
        let (both, left_out) = redact_multiline_full(both);
        if !left_out || bytes == MIN_CUT_CONTEXT_BYTES {
            return (redact_multiline_full(kept).0, both);
        }
        bytes = (bytes - 520).max(MIN_CUT_CONTEXT_BYTES);
    }
}
