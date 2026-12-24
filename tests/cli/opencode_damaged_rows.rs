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

/// A store with a damaged row was not read as it is: a strict scan says so each
/// time it reads the row, after it kept what it found. What only a bound left
/// out is no failure.
#[test]
fn a_strict_scan_fails_for_a_damaged_row_and_keeps_its_detections() {
    for (damage, code, found) in [
        (
            "update session_message set data = '[]'",
            "invalid_native_row",
            1,
        ),
        (
            "update session_message set time_updated = 'x'",
            "untimed_native_row",
            1,
        ),
        (
            "update session_message set id = 'a/b'",
            "unusable_record_id",
            2,
        ),
        (
            "update session_message set session_id = 'a/b'",
            "unusable_session_id",
            2,
        ),
        (
            "update session_message set seq = -1",
            "unusable_sequence",
            2,
        ),
        (
            "update session_v2 set agent = char(10)",
            "unusable_session_metadata",
            2,
        ),
        (
            "update session_message set data = zeroblob(9000000)",
            "oversized_native_cell",
            1,
        ),
    ] {
        let h = Harness::new();
        let writer = Connection::open(&h.database).unwrap();
        writer.execute_batch(SESSION_SCHEMA).unwrap();
        session(&writer, "ses");
        session(&writer, "ses_two");
        call(&writer, "msg_1", 1, T0);
        call(&writer, "msg_2", 2, T0 + 1);
        let sql = match damage.starts_with("update session_v2") {
            true => format!("{damage} where id = 'ses'"),
            false => format!("{damage} where id = 'msg_2'"),
        };
        writer
            .execute_batch(&format!(
                // One session has one detection of a rule.
                "update session_message set session_id = 'ses_two' where id = 'msg_2'; {sql}"
            ))
            .unwrap();
        let strict = code != "oversized_native_cell";
        for scan in 0..2 {
            let output = h.scan_with(&["--fail-on-source-errors"]);
            let expected = if strict { 3 } else { 0 };
            assert_eq!(output.status.code(), Some(expected), "{code}: {output:?}");
            let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
            let units = summary["source_processing"]["quarantined_units"].as_array();
            assert!(units.unwrap().iter().any(|unit| unit["code"] == code));
            let warnings = summary["diagnostic_warnings"].as_array().unwrap().iter();
            let mut failures = warnings.filter(|it| it["classification"] == "observed_failure");
            let failure = failures.next().map(|it| it["code"].as_str().unwrap());
            assert_eq!(failure, strict.then_some("damaged_records_observed"));
            assert!(failures.next().is_none());
            let detections = detections(&h.events(), "synthetic.v2.command");
            assert_eq!(detections, found, "{code}, scan {scan}");
        }
        // Without the flag, the scan completed.
        h.successful();
    }
}
