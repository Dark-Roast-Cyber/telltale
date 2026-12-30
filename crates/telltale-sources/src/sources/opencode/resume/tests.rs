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
        ("session_part:0", (SESSION_PART, 0, false, None)),
        (
            "session_part_earliest",
            (SESSION_PART, i64::MIN, false, None),
        ),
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
        "session_part:-9223372036854775808",
        "session_part_earliest:",
        "session_part_earliest:0",
        "session_part_window:5",
        "session_part_window:5:6",
        "session_part_drain:5",
        "part:5",
    ] {
        assert_eq!(decode(text), None, "{text}");
    }
}

/// The start and the limit below which only messages with parts are read, for a scan
/// at 100 minutes whose overlap begins at 90.
#[test]
fn a_stored_position_goes_back_to_the_overlap_of_its_scan() {
    const MINUTE: i64 = 60_000;
    let read_at = |text: &str, now: u64| {
        let position = decode(text).unwrap();
        let read = DESCRIPTOR.resume_stored(&[(position, 6_000_000)], now);
        let start = read.options.message_min_time_updated.unwrap();
        (start, read.parts_only_below.unwrap())
    };
    let read = |text: &str| read_at(text, 6_000_000);
    let from = 90 * MINUTE;
    for (text, expected) in [
        // Whole windows: at the clock, a little ahead, and further.
        ("session_part:6000000", (from, from)),
        ("session_part:5400000", (80 * MINUTE, 80 * MINUTE)),
        ("session_part:6600000", (from, from)),
        ("session_part:6600001", (100 * MINUTE + 1, 100 * MINUTE + 1)),
        // Cuts: a little ahead, further, and before the overlap.
        ("session_part_window:6300000:6300000", (from, from)),
        (
            "session_part_window:6600001:6600001",
            (6_600_002, 100 * MINUTE + 1),
        ),
        (
            "session_part_window:5000000:5000000",
            (5_000_001, 5_000_000 - 10 * MINUTE),
        ),
        // The catch-up of an upgrade: what the older release read stays read.
        ("session_part_window:5700000:5", (6, 85 * MINUTE)),
        ("session_part_window:6300000:5", (6, from)),
    ] {
        assert_eq!(read(text), expected, "{text}");
    }
    // The scan took long: the clock has reached what was ahead of its start.
    for text in [
        "session_part:9600000",
        "session_part_window:9600000:9600000",
    ] {
        assert_eq!(read_at(text, 9_600_000), (from, from), "{text}");
    }
    // Ahead of one clock only: that of the scan is the later one, and the clock was set
    // back since. Reading begins before the clock of now.
    let window = "session_part_window:6500000:6500000";
    let back = 6_500_000 - 11 * MINUTE;
    let earlier = back - 10 * MINUTE;
    assert_eq!(read_at(window, back as u64), (earlier, earlier));
    // Ahead of both clocks, or a week from one of them, it is told.
    let is_ahead = |scanned: u64, now: u64| {
        let position = decode("session_part:900000000").unwrap();
        DESCRIPTOR
            .resume_stored(&[(position, scanned)], now)
            .is_ahead()
    };
    assert!(!is_ahead(900_000_000, 899_000_000) && !is_ahead(899_000_000, 900_000_000));
    assert!(is_ahead(899_000_000, 899_000_000));
    assert!(is_ahead(1, 900_000_000) && is_ahead(900_000_000, 1));
    // Of two positions, the clock of the one that the read goes on from counts.
    let parts = decode("session_part:6000000").unwrap();
    let message = decode("session_message:9000000").unwrap();
    let both = DESCRIPTOR.resume_stored(&[(message, 1), (parts, 6_000_000)], 6_000_000);
    assert_eq!(both.options.message_min_time_updated, Some(from));
    assert_eq!(DESCRIPTOR.resume_stored(&[], 1), bootstrap());
}

/// A read that selected as much as the next one could has nothing left for it.
#[test]
fn a_read_covers_one_that_starts_later_and_selects_no_more() {
    const NOW: u64 = 6_000_000;
    let read = |text: &str, scanned: u64| {
        DESCRIPTOR.resume_stored(&[(decode(text).unwrap(), scanned)], NOW)
    };
    let parts = read("session_part:6000000", NOW);
    let earlier = read("session_part:5000000", NOW);
    assert!(parts.covers(parts) && earlier.covers(parts) && !parts.covers(earlier));
    // The start of a cut can be as early, with messages without parts left out.
    let cut = read("session_part_window:9000000:5400000", 9_000_000);
    let whole = read("session_part:6000001", 6_000_001);
    assert_eq!(cut.options.message_min_time_updated, Some(5_400_000));
    let start = whole.options.message_min_time_updated;
    assert!(start >= Some(5_400_000) && cut.parts_only_below <= whole.parts_only_below);
    let late = SourceRead {
        parts_only_below: Some(9_000_000),
        ..cut
    };
    assert!(cut.covers(whole) && !late.covers(whole));
    // One that looks for unread parts starts at the first message.
    let messages = read("session_message:6000000", NOW);
    assert!(messages.covers(parts) && !parts.covers(messages));
    // The first read of a store selects its newest messages only.
    assert!(bootstrap().covers(bootstrap()));
    assert!(!bootstrap().covers(parts) && !parts.covers(bootstrap()));

    // By no later clock does a read start before the earliest one.
    for text in [
        "session_part:6000000",
        "session_part:9000000",
        "session_part_window:9000000:5000000",
        "session_message:6000000",
    ] {
        let stored = [(decode(text).unwrap(), NOW)];
        let earliest = DESCRIPTOR.earliest_from(&stored);
        for later in [0, 1, 2_000_000, 9_000_000, 9_000_000_000] {
            let next = DESCRIPTOR.resume_stored(&stored, NOW + later);
            assert!(earliest.covers(next), "{text} {later}");
        }
    }
    let stored = [(decode("session_part:6000000").unwrap(), NOW)];
    let next = DESCRIPTOR.resume_stored(&stored, NOW - 1);
    assert!(!DESCRIPTOR.earliest_from(&stored).covers(next));
}

#[test]
fn a_retired_part_position_still_decodes_but_resumes_nothing() {
    let part = decode("99000000").unwrap();
    assert_eq!(part.stream, PART);
    assert_eq!(resume(&[part]), bootstrap());
    let message = decode("session_message:7").unwrap();
    assert_eq!(resume(&[part, message]), resume(&[message]));
}

/// The earliest position reads what a history scan does. One at 0 is a place that a read
/// reached, in scanner state too, so it keeps its overlap and its regression check.
#[test]
fn only_the_earliest_position_reads_all_history() {
    let earliest = DESCRIPTOR.earliest();
    let message = decode("session_message:9000000").unwrap();
    assert_eq!(resume(&[earliest]), history());
    assert_eq!(resume(&[message, earliest]), history());
    let zero = resume(&[decode("session_part:0").unwrap()]);
    assert_eq!(zero.options.message_resume_high_water, Some(0));
    let start = Some(-OPENCODE_SQLITE_RESUME_OVERLAP_MS);
    assert_eq!(zero.options.message_min_time_updated, start);
    assert!(zero.looks_back);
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
