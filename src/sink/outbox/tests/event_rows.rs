use super::*;

#[test]
fn unknown_persisted_error_class_fails_closed_without_rewriting_row() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("private/outbox.sqlite");
    let event = marked_event("TT_SYNTHETIC_EVENT");
    let mut outbox = Outbox::open(&path).unwrap();
    outbox.insert_event(&event, &["remote"]).unwrap();
    drop(outbox);
    let connection = Connection::open(&path).unwrap();
    connection.execute(
            "UPDATE deliveries SET last_error_class = 'future_application_class' WHERE sink_id = 'remote'",
            [],
        ).unwrap();
    drop(connection);

    let outbox = Outbox::open(&path).unwrap();
    let error = outbox.get_delivery(&event.event_id, "remote").unwrap_err();
    assert_eq!(
        error.downcast_ref::<DeliveryError>().unwrap().class,
        DeliveryErrorClass::DurableStorage
    );
    assert!(
        error
            .to_string()
            .contains("stored delivery error class is invalid")
    );
    assert!(!error.to_string().contains("future_application_class"));
    drop(outbox);
    let connection = Connection::open(&path).unwrap();
    let (state, class): (String, String) = connection
        .query_row(
            "SELECT state, last_error_class FROM deliveries WHERE sink_id = 'remote'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(state, "pending");
    assert_eq!(class, "future_application_class");
}

#[test]
fn stores_canonical_terminal_event_bytes_and_reuses_them_for_retry_and_dead_state() {
    let marker = "TT_PRIVACY_OUTBOX_26";
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let event = marked_event(marker);
    let expected = canonical_bytes(&event);
    let expected_hash: [u8; 32] = Sha256::digest(&expected).into();

    let mut outbox = Outbox::open(&path).expect("open outbox");
    outbox
        .insert_event(&event, &["sink-a"])
        .expect("insert event");

    let stored = outbox
        .get_event(&event.event_id)
        .expect("get event")
        .expect("stored event");
    assert_eq!(stored.event_id, event.event_id);
    assert_eq!(stored.payload, expected);
    assert_eq!(stored.payload_hash, expected_hash);
    assert_payload_is_safe(&stored.payload, marker, "outbox-event-payload");

    record_delivery_for_test(
        &mut outbox,
        &event.event_id,
        "sink-a",
        DeliveryState::Pending,
        1,
        Some(1_700_000_000),
        Some(DeliveryErrorClass::HttpStatus { status: 503 }),
    )
    .expect("record retry state");
    let retry_payload = outbox
        .get_event(&event.event_id)
        .expect("get retry payload")
        .expect("retry event")
        .payload;
    assert_eq!(retry_payload, expected);
    assert_payload_is_safe(&retry_payload, marker, "outbox-retry-payload");

    record_delivery_for_test(
        &mut outbox,
        &event.event_id,
        "sink-a",
        DeliveryState::Dead,
        2,
        None,
        Some(DeliveryErrorClass::SinkApplicationRejected),
    )
    .expect("record dead state");
    let dead_payload = outbox
        .get_event(&event.event_id)
        .expect("get dead payload")
        .expect("dead event")
        .payload;
    assert_eq!(dead_payload, expected);
    assert_payload_is_safe(&dead_payload, marker, "outbox-dead-payload");
}

/// It is asked for each row, so it must not go through all that wait.
#[test]
fn the_next_delivery_is_found_without_sorting_the_queue() {
    let temp = tempdir().expect("temporary directory");
    let outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    let sql = format!("EXPLAIN QUERY PLAN {}", super::super::NEXT_READY_DELIVERY);
    let mut plan = outbox.connection.prepare(&sql).expect("plan");
    let steps = plan
        .query_map(params!["sink", 1, 2], |row| row.get::<_, String>(3))
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .expect("steps");
    assert!(
        !steps.iter().any(|step| step.contains("TEMP B-TREE")),
        "{steps:?}"
    );
}

/// Also after an outage, when many retries are due.
#[test]
fn the_next_retry_is_found_without_reading_all_that_are_due() {
    let temp = tempdir().expect("temporary directory");
    let outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    let many = "PRAGMA foreign_keys = OFF;
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
        INSERT INTO deliveries SELECT i, 'sink', 'pending', 1, 5000 - i, NULL, NULL, 0 FROM n";
    outbox.connection.execute_batch(many).expect("retries");
    let sql = super::super::NEXT_READY_DELIVERY;
    for (now, latest) in [(10_000, 20_000), (-2, -1)] {
        let mut statement = outbox.connection.prepare(sql).expect("query");
        let first = statement.query_row(params!["sink", now, latest], |row| row.get(0));
        // Of those that are due for the longest, the one that came first.
        assert_eq!(first, Ok("4937".to_owned()));
        let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
        assert!(steps < 2_000, "{steps}");
    }
}

/// Only what failed for something temporary can arrive, so only that is sent again. It
/// is not news for the sessions either, before it is given up once more.
#[test]
fn a_given_up_delivery_is_released_with_fresh_attempts() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let mut outbox = Outbox::open(&path).expect("open outbox");
    let events = [(); 6].map(|()| marked_event("TT_RELEASE_GIVEN_UP"));
    let http = |status| Some(DeliveryErrorClass::HttpStatus { status });
    let unauthorized = Some(DeliveryErrorClass::AuthenticationBlocked { status: 401 });
    let dead = DeliveryState::Dead;
    let record = |outbox: &mut Outbox, at: usize, state, class| {
        let id = &events[at].event_id;
        record_delivery_for_test(outbox, id, "sink-a", state, 3, None, class).expect("record");
    };
    for event in &events {
        outbox
            .insert_event(event, &["sink-a", "sink-b"])
            .expect("insert event");
    }
    for (at, state, class) in [
        (0, dead, http(503)),
        (1, dead, Some(DeliveryErrorClass::Timeout)),
        (2, dead, http(400)),
        (3, dead, None),
        (4, DeliveryState::Blocked, unauthorized),
    ] {
        record(&mut outbox, at, state, class);
    }
    let other = &events[0].event_id;
    record_delivery_for_test(&mut outbox, other, "sink-b", dead, 3, None, http(503))
        .expect("record");

    let named = || super::super::given_up(&path).expect("name");
    let before = named();
    let now = 1_700_000_123_456;
    let released = outbox
        .release_given_up_for_sink("sink-a", now)
        .expect("release");
    assert_eq!((released.released, released.refused), (2, 1));
    let state_of = |outbox: &Outbox, at: usize, sink| {
        let row = outbox.get_delivery(&events[at].event_id, sink);
        let row = row.expect("read").expect("row");
        (row.state, row.attempts, row.next_attempt_at)
    };
    for at in [0, 1] {
        let fresh = (DeliveryState::Pending, 0, Some(now));
        assert_eq!(state_of(&outbox, at, "sink-a"), fresh);
    }
    for at in [2, 3] {
        assert_eq!(state_of(&outbox, at, "sink-a").0, dead);
    }
    assert_eq!(state_of(&outbox, 4, "sink-a").0, DeliveryState::Blocked);
    assert_eq!(state_of(&outbox, 0, "sink-b").0, dead);
    assert_eq!(named(), before);

    record(&mut outbox, 5, dead, http(400));
    let after = named();
    assert_ne!(after, before);
    record(&mut outbox, 0, dead, http(503));
    assert_ne!(named(), after);
}

/// Someone can release them while a scan asks. What is released counts on, so the name
/// has to be the same before, meanwhile and after.
#[test]
fn a_release_meanwhile_does_not_change_the_name() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let mut outbox = Outbox::open(&path).expect("open outbox");
    let event = marked_event("TT_RELEASE_MEANWHILE");
    let sinks = (0..150).map(|at| format!("sink-{at}")).collect::<Vec<_>>();
    let ids = sinks.iter().map(String::as_str).collect::<Vec<_>>();
    outbox.insert_event(&event, &ids).expect("event");
    let sql = "UPDATE deliveries SET state = 'dead', last_error_class = 'timeout'";
    outbox.connection.execute(sql, []).expect("given up");
    let before = super::super::given_up(&path).expect("name");
    let is_done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for sink in &sinks {
                // The one that reads can hold the lock for longer than this waits.
                while outbox.release_given_up_for_sink(sink, 1).is_err() {}
            }
            is_done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let reader = Outbox::open_read_only(&path).expect("reader");
        while !is_done.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok(meanwhile) = super::super::name_given_up(&reader.connection) {
                assert_eq!(meanwhile, before);
            }
        }
    });
    assert_eq!(super::super::given_up(&path).expect("name"), before);
}

#[test]
fn release_blocked_for_sink_releases_matching_rows_without_resetting_history() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let events = [
        marked_event("TT_RELEASE_BLOCKED_FIRST"),
        marked_event("TT_RELEASE_BLOCKED_SECOND"),
        marked_event("TT_RELEASE_PENDING"),
        marked_event("TT_RELEASE_ACKED"),
        marked_event("TT_RELEASE_DEAD"),
    ];
    let mut outbox = Outbox::open(&path).expect("open outbox");
    for event in &events {
        outbox
            .insert_event(event, &["sink-a", "sink-b"])
            .expect("insert event");
    }

    record_delivery_for_test(
        &mut outbox,
        &events[0].event_id,
        "sink-a",
        DeliveryState::Blocked,
        3,
        None,
        Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 }),
    )
    .expect("record first blocked row");
    record_delivery_for_test(
        &mut outbox,
        &events[1].event_id,
        "sink-a",
        DeliveryState::Blocked,
        5,
        None,
        Some(DeliveryErrorClass::AuthenticationBlocked { status: 401 }),
    )
    .expect("record second blocked row");
    record_delivery_for_test(
        &mut outbox,
        &events[2].event_id,
        "sink-a",
        DeliveryState::Pending,
        2,
        Some(100),
        Some(DeliveryErrorClass::HttpStatus { status: 429 }),
    )
    .expect("record pending row");
    record_delivery_for_test(
        &mut outbox,
        &events[3].event_id,
        "sink-a",
        DeliveryState::Acked,
        4,
        None,
        None,
    )
    .expect("record acked row");
    record_delivery_for_test(
        &mut outbox,
        &events[4].event_id,
        "sink-a",
        DeliveryState::Dead,
        6,
        None,
        Some(DeliveryErrorClass::SinkApplicationRejected),
    )
    .expect("record dead row");
    record_delivery_for_test(
        &mut outbox,
        &events[0].event_id,
        "sink-b",
        DeliveryState::Blocked,
        7,
        None,
        Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 }),
    )
    .expect("record other sink blocked row");

    let now = 1_700_000_123_456;
    assert_eq!(
        outbox
            .release_blocked_for_sink("sink-a", now)
            .expect("release blocked rows"),
        2
    );
    for (event, attempts, error_class) in [
        (
            &events[0],
            3,
            Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 }),
        ),
        (
            &events[1],
            5,
            Some(DeliveryErrorClass::AuthenticationBlocked { status: 401 }),
        ),
    ] {
        let row = outbox
            .get_delivery(&event.event_id, "sink-a")
            .expect("released delivery lookup")
            .expect("released delivery row");
        assert_eq!(row.state, DeliveryState::Pending);
        assert_eq!(row.attempts, attempts);
        assert_eq!(row.next_attempt_at, Some(now));
        assert_eq!(row.last_error_class, error_class);
        assert_eq!(row.updated_at, now);
    }

    let pending = outbox
        .get_delivery(&events[2].event_id, "sink-a")
        .expect("pending delivery lookup")
        .expect("pending delivery row");
    assert_eq!(pending.state, DeliveryState::Pending);
    assert_eq!(pending.attempts, 2);
    assert_eq!(pending.next_attempt_at, Some(100));
    assert_eq!(
        pending.last_error_class,
        Some(DeliveryErrorClass::HttpStatus { status: 429 })
    );
    assert_eq!(
        outbox
            .get_delivery(&events[3].event_id, "sink-a")
            .expect("acked delivery lookup")
            .expect("acked delivery row")
            .state,
        DeliveryState::Acked
    );
    assert_eq!(
        outbox
            .get_delivery(&events[4].event_id, "sink-a")
            .expect("dead delivery lookup")
            .expect("dead delivery row")
            .state,
        DeliveryState::Dead
    );
    assert_eq!(
        outbox
            .get_delivery(&events[0].event_id, "sink-b")
            .expect("other sink delivery lookup")
            .expect("other sink delivery row")
            .state,
        DeliveryState::Blocked
    );
    assert_eq!(
        outbox
            .release_blocked_for_sink("sink-a", now)
            .expect("repeat release"),
        0
    );
    drop(outbox);

    let reopened = Outbox::open(&path).expect("reopen outbox");
    let row = reopened
        .get_delivery(&events[0].event_id, "sink-a")
        .expect("reopened delivery lookup")
        .expect("reopened delivery row");
    assert_eq!(row.state, DeliveryState::Pending);
    assert_eq!(row.attempts, 3);
    assert_eq!(row.next_attempt_at, Some(now));
    assert_eq!(
        row.last_error_class,
        Some(DeliveryErrorClass::AuthenticationBlocked { status: 403 })
    );
}

#[test]
fn duplicate_event_is_harmless_and_adds_no_row_for_a_later_sink() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let event = marked_event("TT_OUTBOX_DUPLICATE_26");
    let mut outbox = Outbox::open(&path).expect("open outbox");

    outbox
        .insert_event(&event, &["sink-a", "sink-b"])
        .expect("first insert");
    record_delivery_for_test(
        &mut outbox,
        &event.event_id,
        "sink-a",
        DeliveryState::Acked,
        1,
        None,
        None,
    )
    .expect("ack first sink");

    outbox
        .insert_event(&event, &["sink-a", "sink-b", "sink-c"])
        .expect("duplicate insert");

    assert_eq!(
        outbox
            .get_delivery(&event.event_id, "sink-a")
            .expect("get sink a")
            .expect("sink a row")
            .state,
        DeliveryState::Acked
    );
    assert_eq!(
        outbox
            .get_delivery(&event.event_id, "sink-b")
            .expect("get sink b")
            .expect("sink b row")
            .state,
        DeliveryState::Pending
    );
    assert_eq!(
        outbox
            .get_delivery(&event.event_id, "sink-c")
            .expect("get sink c"),
        None
    );
}

#[test]
fn same_event_id_with_different_canonical_bytes_fails_closed_as_payload_collision() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let event = marked_event("TT_OUTBOX_COLLISION_A_26");
    let mut different = event.clone();
    different.evidence[0].redacted_value = "synthetic second payload".to_string();

    let mut outbox = Outbox::open(&path).expect("open outbox");
    outbox
        .insert_event(&event, &["sink-a"])
        .expect("first insert");
    let error = outbox
        .insert_event(&different, &["sink-b"])
        .expect_err("different bytes for one event ID must fail");
    let delivery = error
        .downcast_ref::<DeliveryError>()
        .expect("structured delivery error");
    assert_eq!(delivery.class, DeliveryErrorClass::PayloadCollision);
    assert!(
        outbox
            .get_delivery(&event.event_id, "sink-b")
            .expect("collision lookup")
            .is_none(),
        "collision must not create a delivery row"
    );
}
