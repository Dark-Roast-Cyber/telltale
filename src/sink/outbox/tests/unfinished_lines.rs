//! A last line without a line end, in the active log and in a rotated one, and what
//! an older release noted of it.

use super::super::{GENERATIONS_READ, LOGS_SETTLED};
use super::*;
use crate::sink::jsonl::faults::{self, Fault};

fn line(event: &Event) -> Vec<u8> {
    [&canonical_bytes(event)[..], b"\n"].concat()
}

fn is_stored(outbox: &Outbox, event: &Event) -> bool {
    outbox.get_event(&event.event_id).expect("lookup").is_some()
}

/// As releases up to 0.9.0-rc.1 did: the cursor counts the whole file as seen.
fn count_as_seen(outbox: &Outbox, length: usize) {
    let sql = "UPDATE ingest_cursor SET observed_length = ?1";
    let changed = outbox.connection.execute(sql, [length as i64]);
    assert_eq!(changed.expect("old cursor"), 1);
}

#[test]
fn an_unfinished_line_goes_and_what_was_read_stays() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let [first, second] = ["FIRST", "SECOND"].map(|name| marked_event(&format!("TT_CUT_{name}")));
    let mut outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    // Whether the outbox has read the first event before or not.
    for known in [false, true] {
        fs::write(
            &log_path,
            [line(&first), line(&second)[..50].to_vec()].concat(),
        )
        .expect("log");
        let result = outbox
            .reconcile_jsonl(&log_path, &["sink-a"])
            .expect("ingest");
        assert_eq!(result.ingested_events, usize::from(!known));
        assert!(fs::read(&log_path).expect("log") == line(&first));
        assert!(is_stored(&outbox, &first) && !is_stored(&outbox, &second));
    }
    // A whole record that lacks only its line end is one more event.
    fs::write(&log_path, [line(&first), canonical_bytes(&second)].concat()).expect("log");
    let result = outbox
        .reconcile_jsonl(&log_path, &["sink-a"])
        .expect("ingest");
    assert_eq!(result.ingested_events, 1);
    assert!(fs::read(&log_path).expect("log") == [line(&first), line(&second)].concat());
    assert!(is_stored(&outbox, &second));
}

/// Older releases refuse a log that is shorter than what they noted. So the note is
/// put right before the file is, also when there is nothing new to read.
#[test]
fn the_cursor_is_corrected_before_the_file() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let first = marked_event("TT_OLD_CURSOR");
    let cut = [line(&first), line(&first)[..50].to_vec()].concat();
    let mut outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    fs::write(&log_path, line(&first)).expect("log");
    outbox
        .reconcile_jsonl(&log_path, &["sink-a"])
        .expect("ingest");
    // The line is still there, or someone has removed it.
    for log in [&cut, &line(&first)] {
        fs::write(&log_path, log).expect("log");
        count_as_seen(&outbox, cut.len());
        // The process ends before it cuts the file.
        faults::set(&[Fault::Truncate]);
        let result = outbox.reconcile_jsonl(&log_path, &["sink-a"]);
        assert_eq!(result.is_err(), log.len() == cut.len());
        faults::set(&[]);
        assert!(&fs::read(&log_path).expect("log") == log);
        let cursor = outbox.ingest_cursor().expect("cursor").expect("row");
        assert_eq!(cursor.byte_offset, line(&first).len() as u64);
        assert_eq!(cursor.observed_length, cursor.byte_offset);
    }
    // A record that was read and is gone is something else.
    let shorter = line(&first).len() - 1;
    fs::write(&log_path, &line(&first)[..shorter]).expect("log");
    let error = outbox
        .reconcile_jsonl(&log_path, &["sink-a"])
        .expect_err("a record is missing its end");
    assert!(error.to_string().contains("truncated"), "{error}");
    assert_eq!(fs::read(&log_path).expect("log").len(), shorter);
}

/// Without this the later files would never be read.
#[test]
fn an_unfinished_line_in_a_rotated_log_does_not_hide_the_next_file() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let rotated = temp.path().join("events-2020-01-01.jsonl");
    let [first, second] = ["FIRST", "SECOND"].map(|name| marked_event(&format!("TT_OLD_{name}")));
    let next = event3_durable_batch(&[marked_event("TT_OLD_NEXT")]).expect("batch");
    let limits = capacity_limits(100, 1 << 20);
    for (last, repaired) in [(&line(&first)[..50], true), (b"{\"other\":1", false)] {
        let path = named_private_outbox_path(&temp, if repaired { "cut" } else { "other" });
        let mut outbox = Outbox::open(path).expect("open outbox");
        let log = [line(&first), last.to_vec()].concat();
        fs::write(&rotated, &log).expect("rotated log");
        fs::write(&log_path, line(&second)).expect("active log");
        outbox
            .reconcile_jsonl(&log_path, &["sink-a"])
            .expect("ingest");
        assert!(is_stored(&outbox, &first));
        assert_eq!(is_stored(&outbox, &second), repaired);
        let kept = if repaired { line(&first) } else { log };
        assert!(fs::read(&rotated).expect("rotated log") == kept);
        let admitted = outbox.check_capacity_for_payloads(&log_path, &next.payloads, limits);
        match admitted {
            Ok(()) => assert!(repaired),
            Err(error) => {
                let place = format!("to its first {} bytes", line(&first).len());
                assert!(!repaired && error.to_string().contains(&place), "{error}");
            }
        }
    }
}

/// Each repair starts again at the file it was in, and does not read later ones early.
#[test]
fn many_unfinished_logs_are_read_twice_at_most() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let mut outbox = Outbox::open(private_outbox_path(&temp)).expect("open outbox");
    let events = [(); 12].map(|()| marked_event("TT_MANY"));
    for (index, event) in events.iter().enumerate() {
        let name = format!("events-2020-01-01.{}.jsonl", index + 1);
        let log = [line(event), line(event)[..50].to_vec()].concat();
        fs::write(temp.path().join(name), log).expect("rotated log");
    }
    fs::write(&log_path, line(&marked_event("TT_ACTIVE"))).expect("active log");
    let before = GENERATIONS_READ.get();
    let settled = LOGS_SETTLED.get();
    let result = outbox.reconcile_jsonl(&log_path, &["sink-a"]);
    assert_eq!(result.expect("ingest").ingested_events, events.len() + 1);
    assert_eq!(GENERATIONS_READ.get() - before, 2 * events.len() + 1);
    // What is before the cursor is looked at once, not for each repair.
    assert_eq!(LOGS_SETTLED.get() - settled, 1);
    // What was read before is not read again.
    outbox
        .reconcile_jsonl(&log_path, &["sink-a"])
        .expect("nothing new");
    assert_eq!(GENERATIONS_READ.get() - before, 2 * events.len() + 2);
}
