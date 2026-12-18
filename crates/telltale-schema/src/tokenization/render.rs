//! Rendering tokenized text for output.

use std::borrow::Cow;
use std::ops::Range;

use super::{Slot, is_slot_char};

/// What every slot character becomes in rendered text.
pub const REDACTED_MARKER: &str = "[redacted-secret]";

/// `text` with every slot character replaced by [`REDACTED_MARKER`], and
/// `ranges` (byte ranges into `text`) mapped into the result. A range that
/// starts or ends inside a slot character, or covers one, covers that whole
/// marker. Range ends past the text are clamped to it. The text is borrowed
/// when it holds no slot character.
pub fn render<'a>(text: &'a str, ranges: &[Range<usize>]) -> (Cow<'a, str>, Vec<Range<usize>>) {
    let slots: Vec<usize> = text
        .char_indices()
        .filter(|(_, character)| is_slot_char(*character))
        .map(|(index, _)| index)
        .collect();
    let clamp = |offset: usize| offset.min(text.len());
    if slots.is_empty() {
        return (
            Cow::Borrowed(text),
            ranges
                .iter()
                .map(|range| clamp(range.start)..clamp(range.end))
                .collect(),
        );
    }
    let growth = REDACTED_MARKER.len() - Slot::ENCODED_BYTES;
    let mut rendered = String::with_capacity(text.len() + growth * slots.len());
    let mut position = 0;
    for &slot in &slots {
        rendered.push_str(&text[position..slot]);
        rendered.push_str(REDACTED_MARKER);
        position = slot + Slot::ENCODED_BYTES;
    }
    rendered.push_str(&text[position..]);
    // Slots before `offset`, and the slot `offset` falls strictly inside.
    let locate = |offset: usize| {
        let before = slots.partition_point(|&slot| slot < offset);
        let inside = before
            .checked_sub(1)
            .filter(|&index| offset < slots[index] + Slot::ENCODED_BYTES);
        (before, inside)
    };
    let start = |offset: usize| match locate(offset) {
        (_, Some(index)) => slots[index] + growth * index,
        (before, None) => offset + growth * before,
    };
    let end = |offset: usize| match locate(offset) {
        (_, Some(index)) => slots[index] + growth * index + REDACTED_MARKER.len(),
        (before, None) => offset + growth * before,
    };
    let mapped = ranges
        .iter()
        .map(|range| start(clamp(range.start))..end(clamp(range.end)))
        .collect();
    (Cow::Owned(rendered), mapped)
}
