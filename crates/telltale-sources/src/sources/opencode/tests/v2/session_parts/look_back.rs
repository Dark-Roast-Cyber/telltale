//! What a routine read takes of the rows it selects no more.

use super::*;

const LAST: i64 = T0 + HOUR;

/// `count` calls long ago, and a selected one at `selected`.
fn long_session(count: i64, selected: i64) -> Store {
    let store = store();
    for seq in 0..count {
        store.call_message(&format!("msg_{seq}"), seq, T0 + seq, T0 + seq);
    }
    store.call_message(&format!("msg_{selected}"), selected, LAST, LAST);
    store
}

fn routine(store: &Store) -> AcquisitionBatch {
    store
        .read(store.resume(&[at("session_part", LAST)]))
        .unwrap()
}

/// The places of the earlier rows, in their order.
fn earlier(batch: &AcquisitionBatch) -> Vec<u64> {
    let rows = batch.look_back.iter();
    let rows = rows.map(|earlier| earlier.observation.source().source_sequence().unwrap());
    let mut rows = rows.collect::<Vec<_>>();
    rows.dedup();
    rows
}

fn counted_calls(batch: &AcquisitionBatch) -> u64 {
    let sessions = batch.accounting.sessions.iter();
    sessions
        .map(|session| session.counts.record_counts.tool_call)
        .sum()
}

fn change(store: &Store, change: &str, seq: i64) {
    let sql = format!("update session_message set {change} where seq = ?1");
    assert_eq!(store.connection.execute(&sql, [seq]).unwrap(), 1);
}

#[test]
fn a_routine_read_takes_the_last_ten_calls_and_nothing_else_does() {
    let store = long_session(30, 30);
    let batch = routine(&store);
    assert_eq!(earlier(&batch), (20..30).collect::<Vec<_>>());
    assert_eq!(messages(&batch), ["msg_30"]);
    assert_eq!(counted_calls(&batch), 1);
    let position = |stream, draining, cut| ResumePosition {
        stream,
        checkpoint: LAST,
        draining,
        continue_after: cut,
    };
    for read in [
        store.resume(&[]),
        store.resume(&[position("session_message", false, None)]),
        store.resume(&[position("session_part", true, Some(LAST - 1))]),
        store.resume(&[position("session_part", true, None)]),
        resume_descriptor(&store.source).unwrap().history(),
        SourceRead::new(OpenCodeSqliteReadOptions::default().resume_session_messages_after(LAST)),
    ] {
        assert_eq!(earlier(&store.read(read).unwrap()), Vec::<u64>::new());
    }
}

/// An unfinished window leaves its rows to the next one, which has them itself.
#[test]
fn a_cut_window_takes_no_earlier_rows() {
    let store = long_session(20, 20);
    store.call_message("msg_21", 21, LAST + 1, LAST + 1);
    let mut read = store.resume(&[at("session_part", LAST)]);
    read.options.message_limit = 1;
    let batch = store.read(read).unwrap();
    assert!(batch.progress.is_cut());
    assert!(batch.look_back.is_empty());
}

/// The rows are a run without a gap, back from the first selected one.
#[test]
fn what_cannot_be_read_whole_ends_the_earlier_rows() {
    for (damage, first) in [
        ("data = 'x'", 26),
        ("type = 'unheard-of'", 26),
        ("seq = 25.5", 26),
        ("seq = -4", 19),
        ("seq = 'zz'", 19),
    ] {
        let store = long_session(30, 30);
        change(&store, damage, 25);
        let batch = routine(&store);
        let found = earlier(&batch);
        assert_eq!(found.first(), Some(&first), "{damage}: {found:?}");
        assert_eq!(found.last(), Some(&29), "{damage}: {found:?}");
        assert_eq!(messages(&batch), ["msg_30"]);
        assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
    }
}

/// A chain would otherwise join steps as if nothing were between them.
#[test]
fn a_gap_between_selected_rows_leaves_the_session_without_earlier_ones() {
    let two_selected = || {
        let store = long_session(30, 30);
        store.call_message("msg_31", 31, T0 + 40, T0 + 40);
        store.call_message("msg_32", 32, LAST, LAST);
        store
    };
    let whole = earlier(&routine(&two_selected()));
    assert_eq!((whole.len(), whole.last()), (11, Some(&31)));
    let store = two_selected();
    change(&store, "data = 'x'", 31);
    let batch = routine(&store);
    assert!(batch.look_back.is_empty());
    assert_eq!(messages(&batch), ["msg_30", "msg_32"]);
}

/// The session that changed last comes first.
#[test]
fn a_read_stops_at_its_bounds_and_keeps_what_it_selected() {
    let store = long_session(8, 8);
    for session in ["ses_old", "ses_new"] {
        store.session(session);
        let last = LAST + i64::from(session == "ses_new");
        for (seq, time) in [(0, T0), (1, T0), (2, last)] {
            store.call_message_in(session, &format!("{session}_{seq}"), seq, time, time);
        }
    }
    let take = |rows: (usize, usize), bytes: (usize, usize)| {
        let bounds = Bounds {
            look_back_rows: rows,
            look_back_bytes: bytes,
            ..PRODUCTION
        };
        let batch = with_bounds(bounds, || routine(&store));
        assert_eq!(counted_calls(&batch), 3);
        let rows = batch.look_back.iter();
        let mut rows = rows
            .map(|earlier| earlier.observation.source().native_id().unwrap().to_owned())
            .collect::<Vec<_>>();
        rows.dedup();
        rows
    };
    let bytes = PRODUCTION.look_back_bytes;
    let rows = PRODUCTION.look_back_rows;
    assert_eq!(take(rows, bytes).len(), 12);
    assert_eq!(take((1, 100), bytes).len(), 3);
    assert_eq!(take((100, 2), bytes), ["ses_new_0", "ses_new_1"]);
    assert_eq!(take((100, 0), bytes).len(), 0);
    assert_eq!(take(rows, (0, 100_000)).len(), 0);
    assert_eq!(take(rows, (100_000, 0)).len(), 0);
}

/// Another index would make each read walk the table.
#[test]
fn a_store_without_the_unique_index_has_no_earlier_rows() {
    let store = long_session(5, 5);
    let sql = "drop index session_message_session_seq_idx;
        create unique index part_of_it on session_message (session_id, seq) where seq > 0;
        create index other on session_message (session_id, seq);";
    store.connection.execute_batch(sql).unwrap();
    assert!(routine(&store).look_back.is_empty());
}
