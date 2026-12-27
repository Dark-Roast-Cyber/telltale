//! Calls that say they are reasoning, and calls that are stored twice.

use super::containment::{call_of, calls};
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
