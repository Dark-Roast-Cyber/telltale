//! What one read has room for: sessions, part entries and the parts stored last.

use super::containment::{Host, call_of, calls, read_ids};
use super::*;
use crate::acquisition::{MAX_ATTESTED_SESSIONS, OPENCODE_SQLITE_RESUME_PART_LIMIT};
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};
use std::collections::{BTreeMap, BTreeSet};

/// Sessions with one call each, which holds several activity facts: a tool, a
/// path class and a host of its own.
fn sessions_store(count: usize, time: impl Fn(usize) -> i64) -> Store {
    let store = store();
    store.connection.execute_batch("begin").unwrap();
    for index in 0..count {
        let session = format!("ses_{index:05}");
        let (id, time) = (format!("msg_{index:05}"), time(index));
        store.session(&session);
        store.message_in(&session, &id, 1, time, assistant(json!([]), T0));
        let command = format!("curl -o /tmp/out http://h{index}.example/");
        let input = json!({ "command": command });
        store.part(&id, 0, time, completed_tool(&id, "bash", input, "ok", T0));
    }
    store.connection.execute_batch("commit").unwrap();
    store
}

/// What accounting has no room for costs no call and stops no catch-up.
#[test]
fn more_activity_facts_than_accounting_holds_do_not_stop_the_catch_up() {
    let store = sessions_store(2_049, |index| T0 + index as i64);
    let hosts = (0..4_100)
        .map(|index| format!("http://x{index:x}.a "))
        .collect::<String>();
    store.message("msg_hosts", 1, T0 + 5_000, assistant(json!([]), T0));
    let input = json!({"path": "/tmp/hosts", "content": hosts});
    store.part(
        "msg_hosts",
        0,
        T0 + 5_000,
        completed_tool("hosts", "write", input, "ok", T0),
    );
    store.message("msg_last", 2, T0 + HOUR, assistant(json!([]), T0));
    store.part("msg_last", 0, T0 + HOUR, call("last"));
    let mut host = Host::at("session_message", T0 + HOUR);
    let windows = host.drain(&store);
    assert!(windows.iter().all(|batch| batch.quarantined.is_empty()));
    assert!(windows.iter().all(|batch| batch.bounded.is_empty()));
    let read = windows.iter().flat_map(calls).collect::<Vec<_>>();
    assert_eq!(read.len(), 2_051);
    assert!(read.contains(&call_of("msg_last", 0, "last")));
    assert!(windows.iter().any(|batch| batch.skipped_contributions > 0));
    assert_eq!(host.saved[0].checkpoint, T0 + HOUR);
}

/// More sessions than one acquisition can attest.
#[test]
fn a_window_ends_before_the_session_that_no_longer_fits() {
    let count = MAX_ATTESTED_SESSIONS + 500;
    // Pairs share a time, so the bound falls inside a timestamp group.
    let store = sessions_store(count, |index| T0 + (index as i64 + 1) / 2);
    for mut host in [
        Host::default(),
        Host::at("session_message", T0 + count as i64 / 2),
    ] {
        let windows = host.drain(&store);
        assert_eq!(windows.len(), 2);
        assert_eq!(read_ids(&windows).len(), count);
        assert!(windows.iter().all(|batch| batch.quarantined.is_empty()));
    }
}

/// One timestamp cannot be cut, so the sessions past the bound are reported.
#[test]
fn sessions_past_the_bound_in_one_timestamp_are_reported_and_passed() {
    let store = sessions_store(MAX_ATTESTED_SESSIONS + 3, |_| T0);
    store.message("later", 1, T0 + HOUR, user("later", T0));
    let windows = Host::at("session_message", T0 + HOUR).drain(&store);
    let codes = windows
        .iter()
        .flat_map(quarantine_codes)
        .collect::<Vec<_>>();
    assert_eq!(codes, ["session_capacity_exceeded"; 3]);
    let ids = read_ids(&windows);
    assert_eq!(ids.len(), MAX_ATTESTED_SESSIONS + 1);
    assert_eq!(ids[0], "later");
}

/// Many reasoning parts cost no payload, only entries.
fn reasoning_message(store: &Store, id: &str, seq: i64, time: i64, parts: i64) {
    store.message(id, seq, time, assistant(json!([]), T0));
    store
        .connection
        .execute(
            "with recursive n(i) as (select 0 union all select i + 1 from n where i + 1 < ?2) \
             insert into session_part select ?1, 'ses_synthetic', i, 'reasoning', null, ?3, ?3, '{}' from n",
            rusqlite::params![id, parts, time],
        )
        .unwrap();
}

/// 50,000 entries of any kind, read or not, are one read's share.
#[test]
fn every_part_entry_counts_against_one_bound() {
    // Separate times: the window is cut, and the next one goes on.
    let store = store();
    for seq in 0..7 {
        reasoning_message(&store, &format!("msg_{seq}"), seq, T0 + seq, 9_000);
        store.part(
            &format!("msg_{seq}"),
            9_000,
            T0 + seq,
            call(&format!("{seq}")),
        );
    }
    let mut host = Host::at("session_message", T0 + 6);
    let windows = host.drain(&store);
    assert_eq!(windows.len(), 2);
    assert_eq!(windows.iter().flat_map(calls).count(), 7);
    assert!(windows.iter().all(|batch| batch.quarantined.is_empty()));

    // One time: the messages past the bound are passed and reported.
    store
        .connection
        .execute_batch(&format!(
            "update session_message set time_updated = {T0}; update session_part set time_updated = {T0}"
        ))
        .unwrap();
    store.message("later", 20, T0 + HOUR, user("later", T0));
    let windows = Host::at("session_message", T0 + HOUR).drain(&store);
    let codes = windows
        .iter()
        .flat_map(quarantine_codes)
        .collect::<Vec<_>>();
    assert_eq!(codes, ["oversized_native_cell"; 2]);
    assert_eq!(windows.iter().flat_map(calls).count(), 5);
    assert!(read_ids(&windows).contains(&"later".to_owned()));
}

/// The transcript read has the same bound and continues after it.
#[test]
fn a_transcript_window_counts_its_part_entries() {
    use crate::sources::opencode::session_message::{SessionTranscript, read_session_transcript};
    let store = store();
    for seq in 0..7 {
        reasoning_message(&store, &format!("msg_{seq}"), seq, T0 + seq, 9_000);
    }
    // It refuses a link anywhere in the path; a temporary directory can have one
    // above it.
    let path = store.source.path.canonicalize().unwrap();
    let read = |from| match read_session_transcript(
        &path,
        "ses_synthetic",
        from,
        1_000,
        usize::MAX,
        usize::MAX,
    )
    .unwrap()
    {
        SessionTranscript::Rows(rows) => (rows.records.len(), rows.more),
        SessionTranscript::Unordered => panic!("ordered"),
    };
    assert_eq!(read(0), (5, true));
    assert_eq!(read(5), (2, false));
}

/// The same in the first sample of a store.
#[test]
fn a_late_message_of_a_sample_is_read_before_it_gets_out_of_reach() {
    let bounds = Bounds {
        recent_parts: 2,
        ..PRODUCTION
    };
    let store = store();
    store.call_message("msg_late", 1, T0 + 1, T0 + 5 * HOUR);
    store.message("msg_first", 2, T0 + 2, user("first", T0));
    store.call_message("msg_step", 3, T0 + 3, T0 + 3);
    let mut host = Host {
        window_bytes: Some(1),
        ..Host::default()
    };
    let batches = with_bounds(bounds, || {
        let mut batches = vec![host.window(&store)];
        for index in 0..3 {
            let time = T0 + (7 + index) * HOUR;
            store.call_message(&format!("msg_new_{index}"), 10 + index, time, time);
        }
        batches.extend(host.drain(&store));
        batches
    });
    let ids = read_ids(&batches);
    assert!(ids.contains(&"msg_late".to_owned()), "{ids:?}");
}

/// Messages at one time whose parts use up the entries of a read do not stop
/// it at the plain messages of the same time.
#[test]
fn a_plain_message_is_read_after_the_entries_of_its_timestamp_are_used_up() {
    let bounds = Bounds {
        read_entries: 2,
        ..PRODUCTION
    };
    let store = store();
    store.message("msg_before", 1, T0, user("before", T0));
    let time = T0 + HOUR;
    for (seq, id) in [(2, "msg_a"), (3, "msg_b"), (4, "msg_c")] {
        store.call_message(id, seq, time, time);
        store.part(id, 1, time, call("second"));
    }
    store.message("msg_plain", 5, time, user("plain", time));
    store.message("msg_after", 6, time + 1, user("after", time));
    let batches = with_bounds(bounds, || Host::at("session_part", T0).drain(&store));
    let ids = read_ids(&batches);
    for id in ["msg_a", "msg_plain", "msg_after"] {
        assert!(ids.contains(&id.to_owned()), "{id} {ids:?}");
    }
    let unread = batches
        .iter()
        .flat_map(|batch| &batch.quarantined)
        .map(|unit| (unit.native_id.as_str(), unit.code))
        .collect::<Vec<_>>();
    assert_eq!(
        unread,
        [
            ("msg_b", "oversized_native_cell"),
            ("msg_c", "oversized_native_cell")
        ]
    );
}

/// Every window from `T0` on, with how often each code was reported.
fn drain_timestamp(
    store: &Store,
    message_limit: Option<i64>,
) -> (Vec<AcquisitionBatch>, BTreeMap<&'static str, usize>) {
    store.message("later", 900_000, T0 + HOUR, user("later", T0));
    let batches = Host {
        message_limit,
        ..Host::at("session_part", T0)
    }
    .drain(store);
    let mut codes = BTreeMap::new();
    for unit in batches.iter().flat_map(|batch| &batch.quarantined) {
        *codes.entry(unit.code).or_default() += 1;
    }
    assert!(read_ids(&batches).contains(&"later".to_owned()));
    (batches, codes)
}

fn plain_messages(store: &Store, first: i64, count: i64, text: &str) {
    store.connection.execute_batch("begin").unwrap();
    for seq in first..first + count {
        store.message(&format!("plain_{seq:06}"), seq, T0, user(text, T0));
    }
    store.connection.execute_batch("commit").unwrap();
}

/// More messages without parts at one time than one read takes, also after
/// parts used up its entries: those have no bound for them, the rows do.
#[test]
fn plain_messages_past_the_row_bound_in_one_timestamp_are_reported_and_passed() {
    let bounds = Bounds {
        read_entries: 2,
        group_rows: 20,
        named: 5,
        ..PRODUCTION
    };
    for split in [0, 3] {
        let store = store();
        for seq in 0..split {
            store.call_message(&format!("msg_{seq}"), seq, T0, T0);
        }
        plain_messages(&store, 10, 40, "plain");
        let (batches, codes) = with_bounds(bounds, || drain_timestamp(&store, Some(3)));
        let left_out = 40 + split as usize - 20;
        // One message with parts is past the entry bound and read without them.
        let unread = usize::from(split == 3);
        assert_eq!(
            codes.get("oversized_native_cell"),
            (unread == 1).then_some(&1)
        );
        assert_eq!(codes["timestamp_capacity_exceeded"], 5);
        let rest = batches
            .iter()
            .flat_map(|batch| &batch.quarantined)
            .filter(|unit| unit.code == "timestamp_messages_not_named")
            .map(|unit| (unit.native_id.as_str(), unit.source_sequence))
            .collect::<Vec<_>>();
        assert_eq!(rest, [(T0.to_string().as_str(), left_out as u64 - 5)]);
        let count = batches.iter().flat_map(|batch| &batch.quarantined);
        assert_eq!(
            count
                .map(|unit| unit.stands_for().unwrap_or(1))
                .sum::<u64>() as usize,
            left_out + unread
        );
        assert_eq!(read_ids(&batches).len(), 1 + 20 - unread);
    }
}

/// The bound that production reads have, and that a caller's smaller row limit
/// does not make a timestamp unreadable.
#[test]
fn a_timestamp_is_read_up_to_the_production_row_bound() {
    let store = store();
    plain_messages(&store, 1, OPENCODE_SQLITE_RESUME_PART_LIMIT + 7, "plain");
    let (batches, codes) = drain_timestamp(&store, None);
    assert_eq!(codes, BTreeMap::from([("timestamp_capacity_exceeded", 7)]));
    assert_eq!(
        read_ids(&batches).len() as i64,
        OPENCODE_SQLITE_RESUME_PART_LIMIT + 1
    );

    let store = self::store();
    plain_messages(&store, 1, 30, "plain");
    let read = OpenCodeSqliteReadOptions {
        message_min_time_updated: Some(T0),
        message_limit: 1,
        ..Default::default()
    };
    let batch = store.acquire(read).unwrap();
    assert_eq!(batch.observations.len(), 30);
    assert!(batch.quarantined.is_empty());
}

/// Stored bytes, and what the mapped messages retain, are bounded for one
/// timestamp whether they are in parts or in the messages.
#[test]
fn bytes_past_the_bound_in_one_timestamp_are_reported_and_passed() {
    // What a read does not take is not loaded either: together these rows are
    // twice what the admission of one read allows.
    let large = store();
    plain_messages(&large, 1, 40, &"x".repeat(7_000_000));
    // Stored in parts, then plain messages that need the same room.
    let mixed = store();
    for seq in 1..=3 {
        let id = format!("msg_{seq}");
        mixed.message(&id, seq, T0, assistant(json!([]), T0));
        for ordinal in 0..90 {
            let text = json!({"type": "text", "text": "x".repeat(60_000)});
            mixed.part(&id, ordinal, T0, text);
        }
    }
    plain_messages(&mixed, 10, 100, &"x".repeat(60_000));
    let plain = store();
    plain_messages(&plain, 1, 300, &"x".repeat(60_000));
    for (store, count) in [(large, 40), (mixed, 103), (plain, 300)] {
        plain_messages(&store, 1_000, 1, "small");
        let (batches, codes) = drain_timestamp(&store, None);
        let reported = batches
            .iter()
            .flat_map(|batch| &batch.quarantined)
            .map(|unit| unit.native_id.as_str())
            .collect::<BTreeSet<_>>();
        let read = read_ids(&batches);
        assert!(
            codes.contains_key("timestamp_capacity_exceeded"),
            "{codes:?}"
        );
        // Padding does not hide a message that still fits.
        assert!(read.contains(&"plain_001000".to_owned()), "{codes:?}");
        let all = read
            .iter()
            .map(String::as_str)
            .chain(reported)
            .collect::<BTreeSet<_>>();
        assert_eq!(all.len(), count + 2, "{codes:?}");
    }
}

/// A read passes a whole timestamp, however low its row limit is, so it has to
/// know every late message there.
#[test]
fn late_messages_tied_past_the_row_limit_are_all_read() {
    let store = store();
    for index in 0..6 {
        let session = format!("ses_{index}");
        store.session(&session);
        store.call_message_in(&session, &format!("msg_{index}"), 1, T0, T0 + HOUR);
    }
    store.message("later", 9, T0 + 2 * HOUR, user("later", T0));
    let batches = Host {
        message_limit: Some(1),
        ..Host::at("session_part", T0 + HOUR / 2)
    }
    .drain(&store);
    assert_eq!(batches.iter().flat_map(calls).count(), 6);
    assert!(read_ids(&batches).contains(&"later".to_owned()));
}

/// Late messages that the read takes at their own time count toward the row limit of
/// the search for them. One that the search did not reach is not in the read, so the
/// read must not say that it was complete.
#[test]
fn a_late_message_that_the_search_did_not_reach_is_read_by_the_next_window() {
    // From one timestamp, with changes after it, and two from before the read, whose
    // changes are tied.
    let store = store();
    let messages = [
        ("a", 0, 11 * MINUTE),
        ("b", 0, 12 * MINUTE),
        ("c", -HOUR, 13 * MINUTE),
        ("d", -HOUR, 13 * MINUTE),
    ];
    for (id, own, newest) in messages {
        let session = format!("ses_{id}");
        store.session(&session);
        store.call_message_in(&session, id, 1, T0 + own, T0 + newest);
    }
    let first = store
        .acquire(OpenCodeSqliteReadOptions {
            message_min_time_updated: Some(T0),
            message_limit: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sorted(&first), ["a", "b"]);
    assert!(first.progress.is_cut());

    // The read from `T0` on, and every window after it.
    let drain = |group_rows| {
        let bounds = Bounds {
            group_rows,
            ..PRODUCTION
        };
        let mut host = Host {
            message_limit: Some(1),
            ..Host::at("session_part", T0 + 10 * MINUTE)
        };
        let batches = with_bounds(bounds, || host.drain(&store));
        assert_eq!(host.saved[0].checkpoint, T0 + 13 * MINUTE);
        batches
    };
    let read = read_ids(&drain(PRODUCTION.group_rows));
    let read = read.iter().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(read, BTreeSet::from(["a", "b", "c", "d"]));
    // What a timestamp has no room for is listed, and nothing else is missing.
    let batches = drain(1);
    let read = read_ids(&batches);
    let read = read.iter().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(read, BTreeSet::from(["a", "b", "c"]));
    let listed = batches.iter().flat_map(|batch| &batch.quarantined);
    let listed = listed.map(|unit| (unit.native_id.as_str(), unit.code));
    assert_eq!(
        listed.collect::<Vec<_>>(),
        [
            ("b", "timestamp_capacity_exceeded"),
            ("d", "timestamp_capacity_exceeded")
        ]
    );
}

/// Messages left out for their bytes are not read, but they count toward what
/// the read knows of the late ones: it ends with their timestamp.
#[test]
fn a_late_message_after_a_timestamp_that_does_not_fit_is_read() {
    let store = store();
    let large = json!([{"type": "text", "text": "x".repeat(7_000_000)}]);
    for index in 0..5 {
        let (session, id) = (format!("ses_{index}"), format!("msg_{index}"));
        store.session(&session);
        store.message_in(&session, &id, 1, T0, assistant(large.clone(), T0));
        store.part(&id, 0, T0 + HOUR, call(&id));
    }
    store.session("ses_late");
    store.call_message_in("ses_late", "msg_late", 1, T0, T0 + HOUR + 1);
    store.message("later", 9, T0 + HOUR + 2, user("later", T0));
    let batches = Host {
        message_limit: Some(4),
        ..Host::at("session_part", T0 + HOUR / 2)
    }
    .drain(&store);
    let codes = batches
        .iter()
        .flat_map(quarantine_codes)
        .collect::<Vec<_>>();
    assert!(codes.contains(&"timestamp_capacity_exceeded"), "{codes:?}");
    let ids = read_ids(&batches);
    for id in ["msg_late", "later"] {
        assert!(ids.contains(&id.to_owned()), "{ids:?}");
    }
}

/// What a read does not load of a message takes no room from the others.
#[test]
fn a_sample_is_shortened_only_by_what_it_loads_and_says_so() {
    let bounds = Bounds {
        message_parts: 10,
        read_entries: 40,
        ..PRODUCTION
    };
    let store = store();
    for index in 0..6 {
        store.message(&format!("msg_{index}"), index, T0 + index, user("kept", T0));
    }
    reasoning_message(&store, "msg_large", 10, T0 + 10, 5_000);
    let batch = with_bounds(bounds, || store.acquire_default());
    assert_eq!(sorted(&batch).len(), 6);
    assert_eq!(quarantine_codes(&batch), ["oversized_native_cell"]);

    for index in 0..4 {
        let id = format!("msg_more_{index}");
        reasoning_message(&store, &id, 11 + index, T0 + 11 + index, 9);
    }
    let batch = with_bounds(bounds, || store.acquire_default());
    assert!(batch.observations.is_empty());
    let [unit] = batch.quarantined.as_slice() else {
        panic!("{:?}", batch.quarantined)
    };
    assert_eq!(
        (unit.native_id.as_str(), unit.source_sequence, unit.code),
        ("msg_large", 7, "older_messages_not_sampled")
    );
    assert_eq!(unit.stands_for(), Some(7));
}

/// The late lookup reaches only the parts stored last, so a message it found
/// must not wait for a place that a later window can no longer find.
#[test]
fn a_late_message_is_read_before_other_parts_push_it_out_of_reach() {
    let bounds = Bounds {
        recent_parts: 2,
        ..PRODUCTION
    };
    let store = store();
    store.message("msg_first", 1, T0 + 1, user("first", T0));
    store.call_message("msg_late", 2, T0 + 2, T0 + 5 * HOUR);
    store.message("msg_last", 3, T0 + 6 * HOUR, user("last", T0));
    let mut host = Host::at("session_message", T0 + 6 * HOUR);
    host.window_bytes = Some(1);
    let batches = with_bounds(bounds, || {
        let mut batches = vec![host.window(&store)];
        for index in 0..3 {
            let time = T0 + (7 + index) * HOUR;
            store.call_message(&format!("msg_new_{index}"), 10 + index, time, time);
        }
        batches.extend(host.drain(&store));
        batches
    });
    let late = batches
        .iter()
        .filter(|batch| messages(batch).contains(&"msg_late".to_owned()))
        .map(identities)
        .collect::<Vec<_>>();
    assert!(!late.is_empty(), "{:?}", read_ids(&batches));
    // Read again at its newest part's time, it is the same observation.
    assert!(late.windows(2).all(|pair| pair[0] == pair[1]));
}

/// What damaged rows hold in the columns that place them stays theirs.
#[test]
fn a_damaged_message_outside_the_read_does_not_fail_it() {
    let store = store();
    store.session("ses_damaged");
    store.call_message_in("ses_damaged", "msg_damaged", 1, T0, T0 + 5 * HOUR);
    reasoning_message(&store, "msg_large", 10, T0 + 6 * HOUR, 9);
    store.message("msg_last", 11, T0 + 7 * HOUR, user("last", T0));
    store
        .connection
        .execute_batch("update session_message set time_updated = 0.5 where id = 'msg_damaged'")
        .unwrap();
    let batch = Host::at("session_part", T0 + 7 * HOUR).window(&store);
    assert_eq!(messages(&batch), ["msg_damaged", "msg_last"]);

    store
        .connection
        .execute_batch(&format!(
            "update session_message set time_updated = {T0}, seq = 'x' where id = 'msg_damaged'"
        ))
        .unwrap();
    let bounds = Bounds {
        read_entries: 2,
        ..PRODUCTION
    };
    let batch = with_bounds(bounds, || store.acquire_default());
    assert_eq!(messages(&batch), ["msg_last"]);
    assert_eq!(quarantine_codes(&batch), ["older_messages_not_sampled"]);
}

/// Two timestamps that leave out equally many are two reports.
#[test]
fn the_rest_of_each_timestamp_is_reported_with_that_timestamp() {
    let bounds = Bounds {
        group_rows: 2,
        named: 1,
        ..PRODUCTION
    };
    let store = store();
    for (seq, time) in (1..).zip([T0; 5].into_iter().chain([T0 + 1; 5])) {
        store.message(&format!("msg_{seq:02}"), seq, time, user("plain", T0));
    }
    let (batches, codes) = with_bounds(bounds, || drain_timestamp(&store, Some(2)));
    assert_eq!(codes["timestamp_messages_not_named"], 2);
    let rest = batches
        .iter()
        .flat_map(|batch| &batch.quarantined)
        .filter(|unit| unit.code == "timestamp_messages_not_named")
        .map(|unit| (unit.native_id.clone(), unit.stands_for().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(rest, [(T0.to_string(), 2), ((T0 + 1).to_string(), 2)]);
}

/// The columns beside `data` have no room of their own in a read, so one of
/// them over any sensible length is a defect of its part, and one that no
/// single row bound refuses fills no read.
#[test]
fn a_part_with_oversized_text_beside_its_data_costs_itself_only() {
    const OVER: i64 = 9 * 1024 * 1024;
    const UNDER: i64 = 8 * 1024 * 1024 - 1;
    for (column, bytes, count) in [("type", OVER, 1), ("type", UNDER, 17), ("ordinal", OVER, 1)] {
        let store = store();
        store.message("msg", 1, T0, assistant(json!([]), T0));
        store.part("msg", 100, T0, call("beside"));
        for ordinal in 0..count {
            store.part("msg", ordinal, T0, call("damaged"));
            let sql = format!(
                "update session_part set {column} = replace(hex(zeroblob(?1 / 2)), '0', 'x'), data = '{{}}' \
                 where message_id = 'msg' and ordinal = ?2"
            );
            store.connection.execute(&sql, [bytes, ordinal]).unwrap();
        }
        store.message("later", 2, T0 + HOUR, user("later", T0));
        for mut host in [Host::default(), Host::at("session_message", T0 + HOUR)] {
            let batches = host.drain(&store);
            let codes = batches.iter().flat_map(quarantine_codes);
            assert_eq!(
                codes.collect::<Vec<_>>(),
                ["invalid_native_part"],
                "{column}"
            );
            let calls = batches.iter().flat_map(calls).collect::<Vec<_>>();
            assert_eq!(calls, [call_of("msg", 100, "beside")]);
            assert!(read_ids(&batches).contains(&"later".to_owned()));
        }
    }
}

/// The newest step of a session is looked at in every window, up to the last
/// ordinal that a part can be read at. A part after it, which is reported, does
/// not place its message: the look would have to reach it every time.
#[test]
fn a_part_with_an_ordinal_that_is_never_read_does_not_place_its_message() {
    let bounds = Bounds {
        message_parts: 3,
        recent_parts: 1,
        ..PRODUCTION
    };
    for (ordinal, found) in [
        (0, true),
        (7, true),
        (32_767, true),
        (32_768, false),
        (-1, false),
    ] {
        let store = store();
        store.message("msg_step", 1, T0, assistant(json!([]), T0));
        store.message("msg_last", 2, T0 + 5 * HOUR, user("last", T0));
        for before in 1..5 {
            store.part("msg_step", before, T0, call(&format!("call_{before}")));
        }
        let late = T0 + 6 * HOUR;
        store.part("msg_step", ordinal, late, call("late"));
        let read = || {
            with_bounds(bounds, || {
                Host::at("session_part", T0 + 5 * HOUR).window(&store)
            })
        };
        let batch = read();
        let codes = quarantine_codes(&batch);
        assert_eq!(codes.contains(&"invalid_native_part"), !found, "{ordinal}");
        assert_eq!(messages(&batch).contains(&"msg_step".to_owned()), found);
        // The same when the part is no longer the one stored last.
        store.message("msg_other", 0, T0, user("other", T0));
        store.part("msg_other", 0, T0, call("other"));
        assert_eq!(messages(&read()).contains(&"msg_step".to_owned()), found);
    }
}

/// Every observation of a message holds its id, so one longer than any is replaced. All
/// else is as with an ordinary id: its parts are the message's own and no orphans, and
/// each read, a later one and one after a late part included, holds the same, which has
/// the same identities.
#[test]
fn a_message_with_a_very_long_id_keeps_its_parts_and_its_place() {
    let read = |id: &str| {
        let store = store();
        store.message("msg_0", 1, T0, user("first", T0));
        store.message(id, 2, T0 + MINUTE, assistant(json!([]), T0));
        for ordinal in 0..200 {
            let text = json!({"type": "text", "text": format!("text {ordinal}")});
            store.part(id, ordinal, T0 + MINUTE, text);
        }
        store.part(id, 200, T0 + MINUTE, call("call"));
        store.message("msg_z", 3, T0 + 2 * MINUTE, user("last", T0));
        // By what stands for the id, which is the same everywhere.
        let shown = |batches: &[AcquisitionBatch]| {
            let mut own = BTreeSet::new();
            let batches = batches.iter().map(|batch| {
                let rows = batch.observations.iter().map(|item| {
                    let native = item.source().native_id().unwrap();
                    let known = ["msg_0", "msg_z"].contains(&native);
                    if !known {
                        own.insert(native.to_owned());
                    }
                    let name = if known { native } else { "own" };
                    let child = item.identity_basis().child_ordinal();
                    (name.to_owned(), child, item.stage(), item.sequence())
                });
                let rows = rows.collect::<Vec<_>>();
                let codes = quarantine_codes(batch).into_iter();
                let codes = codes.filter(|code| *code != "unusable_record_id");
                let place = format!("{:?}", batch.progress);
                (rows, codes.collect::<Vec<_>>(), place)
            });
            let batches = batches.collect::<Vec<_>>();
            assert!(own.len() <= 1, "{} ids", own.len());
            (batches, own.pop_first())
        };
        let drain = |stream, from, limit| {
            let host = Host {
                message_limit: limit,
                ..Host::at(stream, from)
            };
            shown(&{ host }.drain(&store))
        };
        let mut reads = vec![shown(&[store.read(store.resume(&[])).unwrap()])];
        for (from, limit) in [(T0, None), (T0, Some(1)), (T0 + 2 * MINUTE, None)] {
            reads.push(drain("session_part", from, limit));
        }
        // A part that is stored late, and a store that is packed.
        store.part(id, 201, T0 + HOUR, call("late"));
        reads.push(drain("session_part", T0 + 2 * MINUTE, None));
        store
            .connection
            .execute_batch("delete from session_message where id = 'msg_0'; vacuum")
            .unwrap();
        reads.push(drain("session_part", T0, None));
        let (reads, own): (Vec<_>, Vec<_>) = reads.into_iter().unzip();
        let own = own.into_iter().flatten().collect::<BTreeSet<_>>();
        assert_eq!(own.len(), 1);
        (reads, own.into_iter().next().unwrap())
    };
    let (ordinary, own) = read("msg_own");
    assert_eq!(own, "msg_own");
    let calls = |rows: &[(String, u32, ObservationStage, Option<u64>)]| {
        rows.iter().filter(|row| row.0 == "own").count()
    };
    assert!(calls(&ordinary[0][0].0) > 200);
    for length in [4_097, 1 << 20] {
        let (reads, own) = read(&"x".repeat(length));
        assert!(own.starts_with("unusable-record-") && own.len() < 100);
        assert_eq!(reads, ordinary, "{length}");
    }
}
