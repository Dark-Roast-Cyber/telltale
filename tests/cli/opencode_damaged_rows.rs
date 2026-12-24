//! Rows of an OpenCode store in a form OpenCode does not write.

use super::*;

const MARKER: &str = "printf synthetic-v2-command-marker";

fn call(writer: &Connection, id: &str, seq: i64, updated: i64) {
    let data = assistant(bash(
        id,
        MARKER,
        serde_json::json!({"status": "running", "metadata": {}}),
    ));
    message(writer, id, "ses", seq, updated, data);
}

/// The damage is reported once and stays counted, and what is stored after it
/// is detected as in any store.
#[test]
fn an_unchanged_damaged_row_is_reported_once_and_hides_nothing() {
    let h = Harness::new();
    let writer = Connection::open(&h.database).unwrap();
    writer.execute_batch(SESSION_SCHEMA).unwrap();
    session(&writer, "ses");
    session(&writer, "ses_model");
    for seq in 1..=3 {
        call(&writer, &format!("msg_{seq}"), seq, T0 + seq * HOUR);
    }
    message(
        &writer,
        "msg_m",
        "ses_model",
        1,
        T0 + HOUR,
        serde_json::json!({"type": "user", "text": "text"}),
    );
    writer
        .execute_batch(
            "update session_message set data = '[\"private-marker\"]' where id = 'msg_1';
             update session_message set time_updated = 'private-marker' where id = 'msg_2';
             update session_v2 set model = 'private-marker' where id = 'ses_model';",
        )
        .unwrap();
    let codes = |summary: &Value| {
        let units = summary["source_processing"]["quarantined_units"].as_array();
        let units = units.unwrap().iter();
        let codes = units.map(|unit| unit["code"].as_str().unwrap().to_owned());
        let mut codes = codes.collect::<Vec<_>>();
        codes.sort();
        codes
    };
    let coverage =
        |summary: &Value| summary["source_processing"]["selected_source_coverage"].clone();

    let first = h.successful();
    assert_eq!(
        codes(&first),
        [
            "invalid_native_row",
            "untimed_native_row",
            "unusable_session_metadata"
        ],
        "{first}"
    );
    assert_eq!(coverage(&first), "partial");
    assert_eq!(h.cursors()["session_part"], T0 + 3 * HOUR);
    assert_eq!(detections(&h.events(), "synthetic.v2.command"), 1);
    assert_eq!(scanner_errors(&h.events()), ["canonical_units_quarantined"]);

    // The store changes, the damaged rows do not.
    for seq in 4..=5 {
        call(&writer, &format!("msg_{seq}"), seq, T0 + seq * HOUR);
        message(
            &writer,
            &format!("msg_m{seq}"),
            "ses_model",
            seq,
            T0 + seq * HOUR,
            serde_json::json!({"type": "user", "text": "text"}),
        );
        let next = h.successful();
        assert_eq!(
            codes(&next),
            ["untimed_native_row", "unusable_session_metadata"],
            "{next}"
        );
        assert_eq!(coverage(&next), "partial");
        assert_eq!(scanner_errors(&h.events()).len(), 1, "{next}");
        assert_eq!(h.cursors()["session_part"], T0 + seq * HOUR);
        let found = detections(&h.events(), "synthetic.v2.command");
        assert_eq!(found, seq as usize - 2);
    }

    // Damaged in another way, it is listed as another row.
    let place = |summary: &Value| {
        let units = summary["source_processing"]["quarantined_units"].as_array();
        let mut units = units.unwrap().iter();
        let unit = units.find(|unit| unit["code"] == "untimed_native_row");
        unit.unwrap()["native_id"].as_str().unwrap().to_owned()
    };
    let before = place(&h.successful());
    assert_eq!(before, place(&first));
    assert!(before.starts_with("row-2-"));
    writer
        .execute_batch("update session_message set data = '[]' where id = 'msg_2'")
        .unwrap();
    assert_ne!(place(&h.successful()), before);
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("private-marker"));
    assert!(!first.to_string().contains("private-marker"));
}
