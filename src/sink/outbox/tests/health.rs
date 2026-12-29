use super::*;

#[test]
fn health_is_metadata_only_and_separates_sink_states() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let first = marked_event("TT_HEALTH_FIRST");
    let second = marked_event("TT_HEALTH_SECOND");
    let third = marked_event("TT_HEALTH_THIRD");
    let first_bytes = canonical_bytes(&first);
    let second_bytes = canonical_bytes(&second);
    let mut outbox = Outbox::open(&path).expect("open outbox");
    for event in [&first, &second, &third] {
        outbox
            .insert_event(event, &["sink-a", "sink-b"])
            .expect("insert event");
    }
    outbox
        .connection
        .execute(
            "UPDATE events SET created_at = CASE event_id
                     WHEN ?1 THEN 100 WHEN ?2 THEN 200 WHEN ?3 THEN 300 END",
            params![first.event_id, second.event_id, third.event_id],
        )
        .expect("set deterministic event times");
    outbox
        .record_delivery_at(
            &first.event_id,
            "sink-a",
            super::super::DeliveryUpdate {
                state: DeliveryState::Pending,
                attempts: 1,
                next_attempt_at: Some(9_999),
                last_error_class: Some(DeliveryErrorClass::HttpStatus { status: 429 }),
                updated_at: 1_000,
            },
        )
        .expect("record retry-delayed row");
    outbox
        .record_delivery_at(
            &second.event_id,
            "sink-a",
            super::super::DeliveryUpdate {
                state: DeliveryState::Blocked,
                attempts: 1,
                next_attempt_at: None,
                last_error_class: Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 }),
                updated_at: 1_100,
            },
        )
        .expect("record blocked row");
    outbox
        .record_delivery_at(
            &third.event_id,
            "sink-a",
            super::super::DeliveryUpdate {
                state: DeliveryState::Dead,
                attempts: 1,
                next_attempt_at: None,
                last_error_class: Some(DeliveryErrorClass::SinkApplicationRejected),
                updated_at: 1_200,
            },
        )
        .expect("record dead row");
    outbox
        .record_delivery_at(
            &first.event_id,
            "sink-b",
            super::super::DeliveryUpdate {
                state: DeliveryState::Acked,
                attempts: 1,
                next_attempt_at: None,
                last_error_class: None,
                updated_at: 1_300,
            },
        )
        .expect("record acknowledged row");

    let health = outbox.health(&["sink-a", "sink-b"], 1_000).expect("health");
    assert_eq!(health.sinks.len(), 2);
    let sink_a = &health.sinks[0];
    assert_eq!(sink_a.sink_id, "sink-a");
    assert_eq!(sink_a.pending_depth, 2);
    assert_eq!(
        sink_a.pending_bytes,
        (first_bytes.len() + second_bytes.len()) as u64
    );
    assert_eq!(sink_a.oldest_pending_age_seconds, Some(900));
    assert_eq!(sink_a.dead_count, 1);
    assert_eq!(sink_a.last_error_at, Some(1_200));
    assert_eq!(
        sink_a.last_error_class,
        Some(DeliveryErrorClass::SinkApplicationRejected)
    );
    let sink_b = &health.sinks[1];
    assert_eq!(sink_b.pending_depth, 2);
    assert_eq!(sink_b.dead_count, 0);
    assert_eq!(sink_b.last_success_at, Some(1_300));
    assert!(sink_b.last_error_at.is_none());

    let rendered = crate::sink::durable_health_json_from_path(&path, &["sink-a", "sink-b"]);
    let rendered = serde_json::to_string(&rendered).expect("health JSON");
    assert!(!rendered.contains("TT_HEALTH_FIRST"));
    assert!(!rendered.contains("TT_HEALTH_SECOND"));
    assert!(!rendered.contains("TT_HEALTH_THIRD"));
}

#[test]
fn health_history_survives_restart_and_read_only_lookup_is_bounded() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let event = marked_event("TT_HEALTH_RESTART");
    let mut outbox = Outbox::open(&path).expect("open outbox");
    outbox
        .insert_event(&event, &["sink"])
        .expect("insert event");
    outbox
        .record_delivery_at(
            &event.event_id,
            "sink",
            super::super::DeliveryUpdate {
                state: DeliveryState::Acked,
                attempts: 1,
                next_attempt_at: None,
                last_error_class: None,
                updated_at: 2_000,
            },
        )
        .expect("record success");
    let failed = marked_event("TT_HEALTH_FAILURE");
    outbox
        .insert_event(&failed, &["sink"])
        .expect("insert failed event");
    outbox
        .record_delivery_at(
            &failed.event_id,
            "sink",
            super::super::DeliveryUpdate {
                state: DeliveryState::Dead,
                attempts: 1,
                next_attempt_at: None,
                last_error_class: Some(DeliveryErrorClass::HttpStatus { status: 500 }),
                updated_at: 3_000,
            },
        )
        .expect("record failure");
    drop(outbox);

    let restarted = Outbox::open_read_only(&path).expect("read-only restart lookup");
    let health = restarted.health(&[], 4_000).expect("restart health");
    assert_eq!(health.sinks[0].last_success_at, Some(2_000));
    assert_eq!(health.sinks[0].last_error_at, Some(3_000));
    assert_eq!(
        health.sinks[0].last_error_class,
        Some(DeliveryErrorClass::HttpStatus { status: 500 })
    );

    let corrupt = temp.path().join("corrupt.sqlite");
    fs::write(&corrupt, b"TT_HEALTH_CORRUPT_SECRET").expect("write corrupt outbox");
    let rendered = crate::sink::durable_health_json_from_path(&corrupt, &[]);
    let rendered = serde_json::to_string(&rendered).expect("unavailable health JSON");
    assert!(rendered.len() < 512);
    assert!(!rendered.contains("TT_HEALTH_CORRUPT_SECRET"));
    assert!(rendered.contains("unavailable"));
}

/// Every delivery that is given up changes the name, and so does another outbox. One
/// that is closed because its event was not to be sent does not, nor does a delivery
/// that can still arrive.
#[test]
fn given_up_deliveries_are_named() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    assert_eq!(super::super::given_up(&path).unwrap(), None);
    let mut outbox = Outbox::open(&path).expect("open outbox");
    assert_eq!(super::super::given_up(&path).unwrap(), None);
    let failed = Some(DeliveryErrorClass::HttpStatus { status: 503 });
    let blocked = Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 });
    for (marker, state, last_error_class, updated_at, name) in [
        ("TT_ONE", DeliveryState::Blocked, blocked, 5, "0@0/100"),
        ("TT_TWO", DeliveryState::Dead, None, 6, "0@0/100"),
        ("TT_THREE", DeliveryState::Dead, failed, 7, "1@7/100"),
        ("TT_FOUR", DeliveryState::Dead, failed, 7, "2@7/100"),
    ] {
        let event = marked_event(marker);
        outbox
            .insert_event(&event, &["sink"])
            .expect("insert event");
        let update = DeliveryUpdate {
            state,
            attempts: 1,
            next_attempt_at: None,
            last_error_class,
            updated_at,
        };
        outbox
            .record_delivery_at(&event.event_id, "sink", update)
            .expect("record delivery");
        let first = "UPDATE events SET created_at = 100 WHERE rowid = 1";
        outbox.connection.execute(first, []).unwrap();
        let named = super::super::given_up(&path).unwrap();
        assert_eq!(named.as_deref(), Some(name), "{marker}");
    }
    // An outbox that another process uses is not one that cannot be read.
    let busy = |path| {
        let error = super::super::given_up(path).unwrap_err();
        crate::file_lock::is_lock_busy(&*error)
    };
    outbox.connection.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(busy(&path));
    drop(outbox);
    fs::write(&path, "no database").unwrap();
    assert!(!busy(&path));
}

/// What a receiver refused for good asks for attention for a week, the rest until it is
/// sent. A clock that was wrong only makes it longer.
#[test]
fn attention_ends_only_where_nothing_can_be_done() {
    let temp = tempdir().expect("temporary directory");
    let mut outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    let event = marked_event("TT_ATTENTION");
    outbox.insert_event(&event, &["sink"]).expect("event");
    let came = 1_800_000_000;
    let sql = format!("UPDATE events SET created_at = {came}");
    outbox.connection.execute(&sql, []).expect("time");
    let refused = Some(DeliveryErrorClass::HttpStatus { status: 400 });
    let exhausted = Some(DeliveryErrorClass::HttpStatus { status: 503 });
    let unauthorized = Some(DeliveryErrorClass::AuthenticationBlocked { status: 401 });
    let given_up = &["delivery_given_up"][..];
    let (minute, day) = (60, 24 * 60 * 60);
    for (state, class, failed, now, reasons) in [
        (DeliveryState::Dead, refused, 0, 6 * day, given_up),
        (DeliveryState::Dead, refused, 0, 8 * day, &[]),
        (DeliveryState::Dead, refused, 30 * day, 8 * day, given_up),
        (DeliveryState::Dead, refused, -minute, 8 * day, given_up),
        (DeliveryState::Dead, exhausted, 0, 800 * day, given_up),
        (DeliveryState::Dead, None, 0, minute, &[]),
        (DeliveryState::Pending, None, 0, 59 * minute, &[]),
        (
            DeliveryState::Pending,
            exhausted,
            0,
            61 * minute,
            &["delivery_pending"],
        ),
        (
            DeliveryState::Blocked,
            unauthorized,
            0,
            minute,
            &["delivery_blocked"],
        ),
        (DeliveryState::Acked, None, 0, 800 * day, &[]),
    ] {
        let update = DeliveryUpdate {
            state,
            attempts: 1,
            next_attempt_at: None,
            last_error_class: class,
            updated_at: (came + failed) * 1_000,
        };
        outbox
            .record_delivery_at(&event.event_id, "sink", update)
            .expect("record delivery");
        let health = outbox.health(&["sink"], came + now).expect("health");
        let sink = &health.sinks[0];
        assert_eq!(
            sink.attention_reasons, reasons,
            "{state:?} {class:?} {failed} {now}"
        );
        let is = |wanted, counts: bool| u64::from(state == wanted && counts);
        assert_eq!(sink.blocked_count, is(DeliveryState::Blocked, true));
        assert_eq!(
            sink.given_up_count,
            is(DeliveryState::Dead, class.is_some())
        );
        let can_help = is(DeliveryState::Dead, class == exhausted);
        assert_eq!(sink.given_up_retryable_count, can_help);
    }
}
