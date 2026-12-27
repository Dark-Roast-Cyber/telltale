//! Calls that say they are reasoning, and calls that are stored twice.

use super::containment::{Host, call_of, calls};
use super::*;
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};

/// A call is one also where the entry says it is reasoning, wherever that is stored.
/// Real reasoning, and what is beside such a call, is in no observation.
#[test]
fn a_call_that_says_it_is_reasoning_is_read_in_both_shapes() {
    let mut disguised = call("disguised");
    disguised["type"] = json!("reasoning");
    disguised["text"] = json!("private-reasoning-marker");
    let entries = [
        json!({"type": "reasoning", "text": "private-reasoning-marker", "time": {"created": T0}}),
        disguised,
        call("plain"),
    ];
    let inline = store();
    inline.message("msg", 1, T0, assistant(json!(entries), T0));
    let split = store();
    split.message("msg", 1, T0, assistant(json!([]), T0));
    for (ordinal, entry) in entries.into_iter().enumerate() {
        split.part("msg", ordinal as i64, T0, entry);
    }
    let (inline, split) = (inline.acquire_default(), split.acquire_default());
    assert_eq!(calls(&inline).len(), 2);
    assert_eq!(
        format!("{:?}", split.observations),
        format!("{:?}", inline.observations)
    );
    assert_eq!(quarantine_codes(&inline), ["unusable_content"]);
    assert_eq!(split.quarantined, inline.quarantined);
    assert!(!format!("{:?}", split.observations).contains("private-reasoning-marker"));
}

/// Looking whether reasoning holds a call takes no room from the calls, and is bounded
/// for each message itself.
#[test]
fn reasoning_takes_no_room_from_a_call() {
    let bounds = Bounds {
        message_bytes: 2_000,
        ..PRODUCTION
    };
    let store = store();
    store.message("msg", 1, T0, assistant(json!([]), T0));
    let reasoning = json!({"type": "reasoning", "text": "x".repeat(900)});
    for ordinal in 0..3 {
        store.part("msg", ordinal, T0, reasoning.clone());
    }
    let mut large = call("large");
    large["state"]["content"][0]["text"] = json!("y".repeat(1_500));
    store.part("msg", 3, T0, large);
    let batch = with_bounds(bounds, || store.acquire_default());
    assert_eq!(calls(&batch), [call_of("msg", 3, "large")]);
    // The third was not looked at.
    assert_eq!(quarantine_codes(&batch), ["oversized_native_cell"]);

    // What is no JSON, or no text, fails nothing.
    for data in ["'{'", "7", "x'ff'"] {
        let sql = format!("update session_part set data = {data} where ordinal < 3");
        store.connection.execute(&sql, []).unwrap();
        let batch = store.acquire_default();
        assert_eq!(calls(&batch), [call_of("msg", 3, "large")]);
        assert!(batch.quarantined.is_empty());
    }
}

/// A call stored twice with the same outcome keeps what either version says of its
/// execution, in both orders, and gets nothing that neither says.
#[test]
fn a_call_stored_twice_keeps_that_it_was_executed() {
    let version = |executed: Option<bool>, ran: Option<i64>| {
        let mut entry = call("id");
        entry.as_object_mut().unwrap().remove("executed");
        entry["time"].as_object_mut().unwrap().remove("ran");
        if let Some(executed) = executed {
            entry["executed"] = json!(executed);
        }
        if let Some(ran) = ran {
            entry["time"]["ran"] = json!(ran);
        }
        entry
    };
    let ran = Some(T0 + 1);
    for (one, other, executed) in [
        (version(Some(true), ran), version(None, None), true),
        (version(Some(true), None), version(Some(true), ran), true),
        (version(Some(true), None), version(None, None), false),
        (version(None, ran), version(None, None), false),
        (version(Some(false), ran), version(None, None), false),
    ] {
        for (part, inline) in [(&one, &other), (&other, &one)] {
            let store = store();
            store.message("msg", 1, T0, assistant(json!([inline]), T0));
            store.part("msg", 0, T0, part.clone());
            let batch = store.acquire_default();
            assert_eq!(calls(&batch).len(), 1);
            let stages = batch.observations.iter().map(|item| item.stage());
            let completed =
                stages.filter(|stage| *stage == ObservationStage::ToolExecutionCompleted);
            assert_eq!(completed.count() == 1, executed, "{part} {inline}");
        }
    }
}

/// Messages with a call each, in a part that says it is reasoning after real reasoning of
/// 1,000 bytes. A read may look at that of about four.
fn reasoning_store(count: i64, time: impl Fn(i64) -> i64) -> (Store, Bounds) {
    let store = store();
    for seq in 0..count {
        let id = format!("msg_{seq:02}");
        store.message(&id, seq, time(seq), assistant(json!([]), T0));
        let text = json!({"type": "reasoning", "text": "x".repeat(1_000)});
        store.part(&id, 0, time(seq), text);
        let mut disguised = call(&id);
        disguised["type"] = json!("reasoning");
        store.part(&id, 1, time(seq), disguised);
    }
    let bounds = Bounds {
        read_reasoning: 5_500,
        ..PRODUCTION
    };
    (store, bounds)
}

/// The codes of `batch`, but for the one of a call that says it is reasoning.
fn other_codes(batch: &AcquisitionBatch) -> Vec<&'static str> {
    let mut codes = quarantine_codes(batch);
    codes.retain(|code| *code != "unusable_content");
    codes
}

/// Looking at reasoning is bounded for each read, which ends before a message whose
/// reasoning no longer fits: the next one takes it, and no call is lost or listed.
#[test]
fn a_read_looks_at_so_much_reasoning_and_the_next_goes_on() {
    let (store, bounds) = reasoning_store(20, |seq| T0 + seq);
    let expected = (0..20).map(|seq| {
        let id = format!("msg_{seq:02}");
        call_of(&id, 1, &id)
    });
    let mut host = Host::at("session_part", T0);
    let mut found = std::collections::BTreeSet::new();
    for window in 0.. {
        assert!(window < 40);
        session_part::REASONING_BYTES.set(0);
        let batch = with_bounds(bounds, || host.window(&store));
        let looked = session_part::REASONING_BYTES.get();
        assert!(looked <= bounds.read_reasoning, "{looked}");
        assert!(other_codes(&batch).is_empty());
        found.extend(calls(&batch));
        if !batch.progress.is_cut() {
            break;
        }
    }
    assert_eq!(found, expected.collect());
}

/// Where no later read goes on, in one timestamp and in the newest sample, a message whose
/// reasoning no longer fits is read all the same, and only its reasoning is listed as
/// not read. A sample looks at the newest first.
#[test]
fn reasoning_a_read_has_no_room_for_is_listed() {
    for newest in [false, true] {
        let (store, bounds) = reasoning_store(20, |seq| T0 + if newest { seq } else { 0 });
        for seq in 0..20 {
            let id = format!("msg_{seq:02}");
            let time = T0 + if newest { seq } else { 0 };
            store.part(&id, 2, time, call(&format!("plain_{seq}")));
        }
        session_part::REASONING_BYTES.set(0);
        let mut host = if newest {
            Host::default()
        } else {
            Host::at("session_part", T0)
        };
        let batch = with_bounds(bounds, || host.window(&store));
        assert!(session_part::REASONING_BYTES.get() <= bounds.read_reasoning);
        let (disguised, plain) = calls(&batch)
            .into_iter()
            .partition::<Vec<_>, _>(|call| call.1 == 1);
        assert_eq!(plain.len(), 20, "{newest}");
        let looked = disguised.len();
        assert!((2..6).contains(&looked), "{looked}");
        let codes = other_codes(&batch);
        assert_eq!(codes, vec!["oversized_native_cell"; 20 - looked]);
        if newest {
            assert!(
                disguised
                    .iter()
                    .all(|call| call.0 >= format!("msg_{:02}", 20 - looked))
            );
        }
    }
}

/// With production bounds, reasoning of an ordinary size cuts no read: the other content
/// ends it long before.
#[test]
fn ordinary_reasoning_cuts_no_read() {
    let store = store();
    store.connection.execute_batch("begin").unwrap();
    for seq in 0..500 {
        let id = format!("msg_{seq:04}");
        store.message(&id, seq, T0 + seq, assistant(json!([]), T0));
        let text = json!({"type": "reasoning", "text": "x".repeat(20_000)});
        store.part(&id, 0, T0 + seq, text);
        store.part(&id, 1, T0 + seq, call(&id));
    }
    store.connection.execute_batch("commit").unwrap();
    for mut host in [Host::at("session_part", T0), Host::default()] {
        session_part::REASONING_BYTES.set(0);
        let batch = host.window(&store);
        assert_eq!(calls(&batch).len(), 500);
        assert!(batch.quarantined.is_empty() && !batch.progress.is_cut());
        // Each is loaded once.
        let looked = session_part::REASONING_BYTES.get();
        assert!(looked < 500 * 20_100, "{looked}");
    }
}
