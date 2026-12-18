//! Rendering slot characters and mapping ranges through the expansion.

use std::borrow::Cow;

use crate::tokenization::{REDACTED_MARKER, Slot, render};

#[test]
fn text_without_slot_characters_is_borrowed() {
    let (text, ranges) = render("plain text", &[0..5, 6..10, 3..99]);
    assert!(matches!(text, Cow::Borrowed("plain text")));
    assert_eq!(ranges, [0..5, 6..10, 3..10]);
}

#[test]
fn ranges_map_through_each_marker() {
    // "ab" + slot (bytes 2..5) + "cd" (bytes 5..7).
    let input = format!("ab{}cd", Slot::API_KEY.character());
    let (text, ranges) = render(
        &input,
        &[
            0..2, // before
            5..7, // after
            3..4, // inside
            1..6, // spanning
            2..5, // exactly the slot
            0..2, // ending where the slot starts
            5..5, // empty, where it ends
        ],
    );
    assert_eq!(text, format!("ab{REDACTED_MARKER}cd"));
    let marker = 2..2 + REDACTED_MARKER.len();
    assert_eq!(
        ranges,
        [
            0..2,
            marker.end..marker.end + 2,
            marker.clone(),
            1..marker.end + 1,
            marker.clone(),
            0..2,
            marker.end..marker.end,
        ]
    );
    assert_eq!(&text[ranges[1].clone()], "cd");
    assert_eq!(&text[ranges[3].clone()], format!("b{REDACTED_MARKER}c"));
}

#[test]
fn several_markers_shift_later_ranges() {
    let slot = Slot::new(4).unwrap().character();
    let input = format!("{slot}x{slot}y");
    let (text, ranges) = render(&input, &[3..4, 7..8, 4..7]);
    assert_eq!(text, format!("{REDACTED_MARKER}x{REDACTED_MARKER}y"));
    let (x, y) = (&text[ranges[0].clone()], &text[ranges[1].clone()]);
    assert_eq!((x, y), ("x", "y"));
    assert_eq!(&text[ranges[2].clone()], REDACTED_MARKER);
}
