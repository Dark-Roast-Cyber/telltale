//! Logs that the names show to be missing, which is told and stops nothing.

use super::super::super::file_name;
use super::*;

/// The names show that one is gone, and nobody knows what was in it. That is told once.
#[test]
fn a_log_that_is_missing_in_the_middle_is_told_once() {
    for reused in [false, true] {
        let (mut journal, events) = if reused {
            rotations_without_the_outbox(4)
        } else {
            let journal = Journal::new();
            let events = (0..4).map(|_| journal.write()).collect();
            (journal, events)
        };
        let files = journal.files();
        let [.., gone, after, _last, _active] = &files[..] else {
            panic!("{files:?}");
        };
        fs::remove_file(&gone.path).expect("delete");
        assert_eq!(journal.missing(), [file_name(&after.path)]);
        let received = events.iter().map(|event| journal.is_pending(event));
        assert_eq!(received.collect::<Vec<_>>(), [false, true, true, true]);
        assert_eq!(journal.missing(), [""; 0]);
        let next = journal.write();
        assert_eq!(journal.missing(), [""; 0]);
        assert!(journal.is_pending(&next));
    }
}

/// Nothing tells it again once it is stored, so it is told before. Here another process
/// reads the outbox, which keeps the scan from storing anything.
#[test]
fn a_missing_log_is_told_even_if_nothing_is_stored() {
    let mut journal = Journal::new();
    for _ in 0..4 {
        journal.write();
    }
    let files = journal.files();
    fs::remove_file(&files[files.len() - 3].path).expect("delete");
    let reader = Connection::open(&journal.outbox_path).expect("reader");
    let begin = "BEGIN; SELECT count(*) FROM events";
    reader.execute_batch(begin).expect("read");
    let zero = std::time::Duration::ZERO;
    journal
        .outbox
        .connection
        .busy_timeout(zero)
        .expect("no wait");
    let told = || {
        let warned = crate::sink::WARNED.take();
        warned
            .iter()
            .filter(|text| text.contains("is missing before"))
            .count()
    };
    journal.reconcile().expect_err("not stored");
    assert_eq!(told(), 1);
    reader.execute_batch("COMMIT").expect("done");
    for again in [1, 0] {
        journal.reconcile().expect("goes on");
        assert_eq!(told(), again);
    }
}

/// What the old outbox read and deleted since is no loss to a new one.
#[test]
fn a_new_outbox_tells_of_no_missing_log() {
    let mut journal = Journal::new();
    let _ = (0..3).map(|_| journal.write()).collect::<Vec<_>>();
    fs::remove_file(&journal.files()[1].path).expect("delete");
    journal.outbox = Outbox::open(named_private_outbox_path(&journal._temp, "new")).expect("new");
    assert_eq!(journal.missing(), [""; 0]);
}

/// Releases up to 0.9.0-rc.1 used free counters again, so what they have read can be
/// behind a gap.
#[test]
fn a_gap_before_a_log_that_was_read_is_no_missing_one() {
    for changed in [false, true] {
        let mut journal = Journal::new();
        for _ in 0..2 {
            journal.write();
            journal.reconcile().expect("ingest");
        }
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 2);
        assert_eq!(report.pruned, 1);
        let new = journal.write();
        let files = journal.files();
        let [read, _, cursor, _active] = &files[..] else {
            panic!("{files:?}");
        };
        // The cursor's file has the lowest counter, as if that had been free.
        let first = journal._temp.path().join("events-2020-01-01.jsonl");
        fs::rename(&cursor.path, first).expect("lowest name");
        let not_read = marked_event("TT_NOT_READ");
        if changed {
            let text = [fs::read(&read.path).expect("log"), line(&not_read)].concat();
            fs::write(&read.path, text).expect("one more record");
        }
        journal.reuse();
        // One more record says that it was not read as it is, so it is told, and read.
        assert_eq!(journal.missing().len(), usize::from(changed));
        assert!(journal.is_pending(&new));
        assert_eq!(journal.is_pending(&not_read), changed);
    }
}

/// Also when the last rotation was interrupted, so that there is no active log.
#[test]
fn a_missing_log_is_told_after_a_rotation_that_was_interrupted() {
    let mut journal = Journal::new();
    for _ in 0..3 {
        journal.write_best_effort(5).expect("event");
        journal.reuse();
    }
    faults::set(&[Fault::Rotated]);
    journal.write_best_effort(5).expect_err("killed");
    let files = journal.files();
    fs::remove_file(&files[files.len() - 2].path).expect("delete");
    assert_eq!(journal.missing(), [file_name(&files[files.len() - 1].path)]);
}
