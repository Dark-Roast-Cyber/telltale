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
