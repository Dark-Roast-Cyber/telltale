use super::*;

#[test]
fn positions_round_trip_through_canonical_token_text() {
    for (text, position) in [
        ("5", (PART, 5, false, None)),
        ("session_message:7", (SESSION_MESSAGE, 7, false, None)),
        ("session_message_drain:7", (SESSION_MESSAGE, 7, true, None)),
        (
            "session_message_window:1900:-1",
            (SESSION_MESSAGE, 1900, true, Some(-1)),
        ),
        ("session_part:7", (SESSION_PART, 7, false, None)),
        (
            "session_part_window:1900:-1",
            (SESSION_PART, 1900, true, Some(-1)),
        ),
    ] {
        let (stream, checkpoint, draining, continue_after) = position;
        let position = ResumePosition {
            stream,
            checkpoint,
            draining,
            continue_after,
        };
        assert_eq!(decode(text), Some(position), "{text}");
        assert_eq!(encode(position), text);
    }
    for text in [
        "",
        "-1",
        "+5",
        "05",
        "5:6",
        "session_message:",
        "session_message:-1",
        "session_message_window:5",
        "session_message_window:5:6",
        "session_message_window:5:+1",
        "session_message_drain:5:1",
        "session_part:",
        "session_part:-1",
        "session_part_window:5",
        "session_part_window:5:6",
        "session_part_drain:5",
        "part:5",
    ] {
        assert_eq!(decode(text), None, "{text}");
    }
}

#[test]
fn a_retired_part_position_still_decodes_but_resumes_nothing() {
    let part = decode("99000000").unwrap();
    assert_eq!(part.stream, PART);
    assert_eq!(resume(&[part]), bootstrap());
    let message = decode("session_message:7").unwrap();
    assert_eq!(resume(&[part, message]), resume(&[message]));
}

#[test]
fn a_part_position_replaces_the_message_position_and_keeps_the_higher_checkpoint() {
    const OVERLAP: i64 = OPENCODE_SQLITE_RESUME_OVERLAP_MS;
    let message = decode("session_message:9000000").unwrap();
    let parts = decode("session_part_window:9000000:5").unwrap();
    let upgrade = resume(&[message]);
    assert!(upgrade.finds_unread_parts);
    assert!(!upgrade.continue_after(5).finds_unread_parts);
    let drained = resume(&[parts]);
    assert_eq!(drained, resume(&[message, parts]));
    assert!(!drained.finds_unread_parts);
    assert_eq!(drained.options.message_min_time_updated, Some(6));
    for read in [upgrade, drained, upgrade.continue_after(5)] {
        assert_eq!(read.parts_only_below, Some(9_000_000 - OVERLAP));
        assert_eq!(read.options.message_resume_high_water, Some(9_000_000));
    }
    // An older release that ran after a complete position proves nothing.
    let complete = decode("session_part:2000000").unwrap();
    let downgraded = resume(&[message, complete]);
    assert_eq!(downgraded.parts_only_below, Some(2_000_000 - OVERLAP));
    assert_eq!(
        downgraded.options.message_resume_high_water,
        Some(9_000_000)
    );
    assert_eq!(DESCRIPTOR.superseded_by(SESSION_PART), [SESSION_MESSAGE]);
    for stream in [SESSION_MESSAGE, PART] {
        assert!(DESCRIPTOR.superseded_by(stream).is_empty());
    }
}
