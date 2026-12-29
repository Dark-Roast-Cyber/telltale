//! An active log that something else deleted.

use super::*;
use std::fs;

/// Its events may never have been sent. A log that was never there is no loss.
#[test]
fn an_active_log_that_is_gone_is_noticed_by_the_rotated_ones() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let rotation = RotationConfig {
        max_size_bytes: 1,
        keep: 5,
    };
    let is_gone = || super::super::active_log_is_gone(&log_path, &rotation).expect("look");
    assert!(!is_gone());
    let sink = LocalJsonlSink::with_rotation(&log_path, rotation.clone());
    sink.emit(&[make_health_event()]).expect("first");
    fs::remove_file(&log_path).expect("delete");
    assert!(!is_gone(), "nothing shows it");
    for _ in 0..2 {
        sink.emit(&[make_health_event()]).expect("event");
        assert!(!is_gone());
    }
    fs::remove_file(&log_path).expect("delete");
    assert!(is_gone());
    sink.emit(&[make_health_event()]).expect("a new log");
    assert!(!is_gone());
}
