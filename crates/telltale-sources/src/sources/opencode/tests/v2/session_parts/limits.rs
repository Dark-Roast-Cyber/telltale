//! What one read has room for: sessions, part entries and the parts stored last.

use super::containment::{Host, calls, read_ids};
use super::*;
use crate::acquisition::MAX_ATTESTED_SESSIONS;
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};

fn sessions_store(count: usize, time: impl Fn(usize) -> i64) -> Store {
    let store = store();
    store.connection.execute_batch("begin").unwrap();
    for index in 0..count {
        let session = format!("ses_{index:05}");
        store.session(&session);
        store.call_message_in(
            &session,
            &format!("msg_{index:05}"),
            1,
            time(index),
            time(index),
        );
    }
    store.connection.execute_batch("commit").unwrap();
    store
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
    let read = |from| match read_session_transcript(
        &store.source.path,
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
        ("msg_large", 10, "older_messages_not_sampled")
    );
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
    assert_eq!(messages(&batch), ["msg_last"]);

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
