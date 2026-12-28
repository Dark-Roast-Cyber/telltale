//! Log files that come, go and change beside the outbox: what is certain goes on, and
//! everything else is refused with what a person can do.

use super::super::{GENERATIONS_READ, Settled, settle_generations};
use super::*;
use crate::sink::jsonl::faults::{self, Fault};

const SINKS: &[&str] = &["sink-a"];

struct Journal {
    _temp: tempfile::TempDir,
    log_path: std::path::PathBuf,
    outbox_path: std::path::PathBuf,
    rotated: std::path::PathBuf,
    outbox: Outbox,
}

impl Journal {
    /// One rotated file and the active one, both read.
    fn new() -> Self {
        let (temp, log_path, outbox_path, _, _, rotated) = prepare_rotated_journal();
        let mut outbox = Outbox::open(&outbox_path).expect("open outbox");
        outbox.reconcile_jsonl(&log_path, SINKS).expect("ingest");
        Self {
            _temp: temp,
            log_path,
            outbox_path,
            rotated,
            outbox,
        }
    }

    /// Rotates first. Returns the event.
    fn write(&self) -> Event {
        let event = marked_event("TT_LOG_FILES");
        let rotation = crate::sink::RotationConfig {
            max_size_bytes: 1,
            keep: 0,
        };
        LocalJsonlSink::with_rotation(&self.log_path, rotation)
            .with_durable_rotation()
            .emit(std::slice::from_ref(&event))
            .expect("rotate and write");
        event
    }

    /// As `write`, but by best-effort delivery, which deletes all but `keep` rotated files.
    fn write_best_effort(&self, keep: usize) -> Result<Event, String> {
        let event = marked_event("TT_BEST_EFFORT");
        let max_size_bytes = 1;
        let rotation = crate::sink::RotationConfig {
            max_size_bytes,
            keep,
        };
        LocalJsonlSink::with_rotation(&self.log_path, rotation)
            .emit(std::slice::from_ref(&event))
            .map(|()| event)
            .map_err(|error| error.to_string())
    }

    /// As a later scan does with the same outbox.
    fn reopen(&mut self) {
        self.outbox = Outbox::open(&self.outbox_path).expect("reopen outbox");
    }

    /// An event that waits and one that is blocked, both read before.
    fn waiting_rows(&mut self) -> [(String, DeliveryState); 2] {
        let mut statement = self
            .outbox
            .connection
            .prepare("SELECT event_id FROM events ORDER BY rowid")
            .expect("events");
        let ids = statement
            .query_map([], |row| row.get::<_, String>(0))
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .expect("two events");
        drop(statement);
        let [pending, blocked] = ids.try_into().expect("two events");
        record_delivery_for_test(
            &mut self.outbox,
            &blocked,
            SINKS[0],
            DeliveryState::Blocked,
            1,
            None,
            None,
        )
        .expect("blocked");
        [
            (pending, DeliveryState::Pending),
            (blocked, DeliveryState::Blocked),
        ]
    }

    fn assert_rows(&self, rows: &[(String, DeliveryState)]) {
        for (event_id, state) in rows {
            let row = self.outbox.get_delivery(event_id, SINKS[0]);
            assert_eq!(row.expect("lookup").expect("row").state, *state);
        }
    }

    fn reconcile(&mut self) -> Result<usize, String> {
        let result = self.outbox.reconcile_jsonl(&self.log_path, SINKS);
        result
            .map(|result| result.ingested_events)
            .map_err(|error| error.to_string())
    }

    fn files(&self) -> Vec<JsonlGeneration> {
        discover_jsonl_generations(&self.log_path).expect("files")
    }

    fn identity(&self, path: &std::path::Path) -> String {
        let files = discover_jsonl_generations(&self.log_path).expect("files");
        let file = files.into_iter().find(|file| file.path == path);
        file.expect("known file").identity
    }

    /// As if the active log had the identity of a file that was read and deleted
    /// before. The file system can also do this itself while a test runs.
    fn reuse(&self) -> String {
        let active = self.identity(&self.log_path);
        let connection = &self.outbox.connection;
        connection
            .execute(
                "INSERT OR REPLACE INTO journal_generations
                 SELECT ?1, value, 1, 'pruned', 1 FROM meta WHERE key = 'journal_path_hash'",
                [&active],
            )
            .expect("record of the deleted file");
        connection
            .execute(
                "INSERT OR REPLACE INTO event_origins
                 SELECT event_id, ?1, 0 FROM events LIMIT 1",
                [&active],
            )
            .expect("origin in the deleted file");
        active
    }

    /// A log with an older name than all others.
    fn older_log(&self, text: &[u8]) -> std::path::PathBuf {
        let path = self._temp.path().join("events-2020-01-01.jsonl");
        fs::write(&path, text).expect("older log");
        path
    }

    fn record_as_an_earlier_release(&self, path: &std::path::Path) {
        self.outbox
            .connection
            .execute(
                "INSERT INTO journal_generations
                 SELECT ?1, value, 1, 'present', NULL FROM meta WHERE key = 'journal_path_hash'",
                [self.identity(path)],
            )
            .expect("record");
    }

    /// Where an event was in the deleted file whose identity this one has.
    fn add_stale_origin(&self, path: &std::path::Path) {
        self.outbox
            .connection
            .execute(
                "INSERT INTO event_origins SELECT event_id, ?1, 0 FROM events LIMIT 1",
                [self.identity(path)],
            )
            .expect("stale origin");
    }

    fn settle(&mut self) -> Settled {
        let files = self.files();
        let cursor = self.outbox.ingest_cursor().expect("cursor");
        let transaction = self.outbox.connection.transaction().expect("transaction");
        let hash = journal_path_hash(&self.log_path);
        let settled =
            settle_generations(&transaction, &self.log_path, &hash, &files, cursor.as_ref());
        transaction.commit().expect("commit");
        settled.expect("settled")
    }

    fn is_pending(&self, event: &Event) -> bool {
        let row = self.outbox.get_delivery(&event.event_id, SINKS[0]);
        row.expect("lookup")
            .is_some_and(|row| row.state == DeliveryState::Pending)
    }

    /// Refused, and nothing of the outbox has changed.
    fn assert_refused(&mut self, state: &str, advice: &str) {
        let cursor = self.outbox.ingest_cursor().expect("cursor");
        let records = read_generation_metadata(&self.outbox.connection).expect("records");
        let error = self.reconcile().expect_err("refused");
        assert!(error.contains(state) && error.contains(advice), "{error}");
        assert_eq!(self.outbox.ingest_cursor().expect("cursor"), cursor);
        let after = read_generation_metadata(&self.outbox.connection).expect("records");
        assert_eq!(after, records);
    }
}

fn line_text(event: &Event) -> String {
    String::from_utf8(line(event)).expect("text")
}

fn line(event: &Event) -> Vec<u8> {
    [&canonical_bytes(event)[..], b"\n"].concat()
}

/// Also when it starts with the same event as the deleted file and goes on otherwise.
#[test]
fn a_new_active_log_with_the_identity_of_a_pruned_one_is_read_from_its_start() {
    for same_start in [false, true] {
        let mut journal = Journal::new();
        let start = fs::read(&journal.rotated).expect("rotated log");
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 0);
        assert_eq!(report.pruned, 1);
        let third = journal.write();
        if same_start {
            fs::write(&journal.log_path, [start, line(&third)].concat()).expect("log");
        }
        let reused = journal.reuse();
        journal.reconcile().expect("a new file");
        assert!(journal.is_pending(&third));
        let cursor = journal
            .outbox
            .ingest_cursor()
            .expect("cursor")
            .expect("row");
        let length = fs::metadata(&journal.log_path).expect("log").len();
        assert_eq!((cursor.generation_id, cursor.byte_offset), (reused, length));
        // It is deleted like any other when its turn comes.
        let fourth = journal.write();
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&fourth));
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 0);
        assert_eq!((report.pruned, report.protected), (2, 0), "{report:?}");
    }
}

/// The process ended after the file was made and before anything was in it.
#[test]
fn an_empty_active_log_with_the_identity_of_a_pruned_one_is_taken() {
    let mut journal = Journal::new();
    journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    let event = journal.write();
    fs::write(&journal.log_path, "").expect("empty log");
    journal.reuse();
    assert_eq!(journal.reconcile(), Ok(0));
    fs::write(&journal.log_path, line(&event)).expect("first event");
    assert_eq!(journal.reconcile(), Ok(1));
    assert!(journal.is_pending(&event));
}

/// The cursor has to be right first: it says that everything before was read.
#[test]
fn a_reused_identity_is_refused_when_the_cursor_does_not_hold() {
    let mut journal = Journal::new();
    journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    journal.write();
    journal.reuse();
    let files = discover_jsonl_generations(&journal.log_path).expect("files");
    let mut read = fs::read(&files[0].path).expect("read log");
    read[40] ^= 1;
    fs::write(&files[0].path, read).expect("changed log");
    journal.assert_refused("integrity check failed", "new delivery.outbox_path");
}

/// Durable delivery was off while the log was rotated `count` times, and each new file
/// got the identity of a file that was read and deleted before. File systems do that,
/// but not each time, so the durable writer and the records stand in for it here.
/// Returns the new events.
fn rotations_without_the_outbox(count: usize) -> (Journal, Vec<Event>) {
    let journal = Journal::new();
    let events = (0..count).map(|_| {
        let event = journal.write();
        journal.reuse();
        event
    });
    let events = events.collect();
    (journal, events)
}

#[test]
fn logs_of_a_time_without_the_outbox_are_read_from_their_start() {
    for count in [2, 5] {
        let (mut journal, events) = rotations_without_the_outbox(count);
        assert_eq!(journal.reconcile(), Ok(count));
        assert!(events.iter().all(|event| journal.is_pending(event)));
        assert_eq!(journal.reconcile(), Ok(0));
        let next = journal.write();
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&next));
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 0);
        assert_eq!(report.protected, 0, "{report:?}");
    }
}

/// The names show that one is gone, and nobody knows what was in it.
#[test]
fn a_reused_identity_is_refused_when_a_log_in_the_middle_is_missing() {
    let (mut journal, _) = rotations_without_the_outbox(3);
    let files = journal.files();
    fs::remove_file(&files[files.len() - 3].path).expect("delete");
    journal.assert_refused("reappeared as", "Set a new delivery.outbox_path");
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
        if changed {
            let other = line(&marked_event("TT_NOT_READ"));
            let text = [fs::read(&read.path).expect("log"), other].concat();
            fs::write(&read.path, text).expect("one more record");
        }
        journal.reuse();
        if changed {
            journal.assert_refused("reappeared as", "Set a new delivery.outbox_path");
        } else {
            journal.reconcile().expect("nothing is missing");
            assert!(journal.is_pending(&new));
        }
    }
}

/// What is in it is no Telltale record, so none of the files is taken over.
#[test]
fn a_foreign_file_among_the_new_logs_is_refused() {
    let (mut journal, _) = rotations_without_the_outbox(3);
    let files = journal.files();
    fs::write(&files[files.len() - 2].path, "{\"other\":1}\n").expect("foreign file");
    journal.assert_refused("line 1 is damaged or empty", "A new outbox does not help");
    // The same for the file that the cursor is in.
    let (mut journal, _) = rotations_without_the_outbox(3);
    let files = journal.files();
    let foreign = "{\"other\":1}\n".repeat(200);
    fs::write(&files[files.len() - 4].path, foreign).expect("foreign file");
    journal.assert_refused("the log last read was", "Set a new delivery.outbox_path");
}

/// It would not be read, because the cursor is past it.
#[test]
fn a_reused_identity_before_the_cursor_is_refused() {
    let mut journal = Journal::new();
    journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    journal.write();
    journal.reuse();
    let older = journal._temp.path().join("events-2020-01-01.jsonl");
    fs::rename(&journal.log_path, &older).expect("older name");
    append_jsonl_events(&journal.log_path, &[marked_event("TT_ACTIVE")]).expect("active log");
    journal.assert_refused("reappeared as events-2020-01-01", "move the file away");
}

/// Longer ones would lose the advice at their end.
#[test]
fn every_refusal_fits_a_diagnostic() {
    use super::super as outbox;
    for text in [
        outbox::CHANGED_LOG,
        outbox::CURSOR_FILE_GONE,
        outbox::CURSOR_IN_A_LINE,
        outbox::OTHER_LOG_PATH,
        outbox::TRUNCATED_LOG,
    ] {
        let shown = outbox::storage_message(text).to_string();
        assert!(shown.starts_with(text), "{shown}");
    }
}

/// The outbox holds everything of it, also while the events still wait.
#[test]
fn a_rotated_log_that_was_read_can_be_deleted_by_hand() {
    let mut journal = Journal::new();
    let pending = |journal: &Journal| {
        let sql = "SELECT count(*) FROM deliveries WHERE state = 'pending'";
        let count = journal
            .outbox
            .connection
            .query_row(sql, [], |row| row.get::<_, i64>(0));
        count.expect("count")
    };
    assert_eq!(pending(&journal), 2);
    fs::remove_file(&journal.rotated).expect("free some space");
    journal.outbox = Outbox::open(&journal.outbox_path).expect("restart");
    assert_eq!(journal.reconcile(), Ok(0));
    let next = journal.write();
    assert_eq!(journal.reconcile(), Ok(1));
    assert!(journal.is_pending(&next));
    assert_eq!(pending(&journal), 3);
}

#[test]
fn a_missing_log_that_was_not_read_to_its_end_is_refused() {
    let state = "missing present generation";
    // The cursor is still in it: more was written before it was rotated.
    let mut journal = Journal::new();
    append_jsonl_events(&journal.log_path, &[marked_event("TT_UNREAD")]).expect("event");
    journal.write();
    let files = discover_jsonl_generations(&journal.log_path).expect("files");
    let partly_read = &files[files.len() - 2].path;
    let aside = journal._temp.path().join("aside");
    fs::rename(partly_read, &aside).expect("move away");
    journal.assert_refused(state, "Set a new delivery.outbox_path");
    fs::rename(&aside, partly_read).expect("move back");
    assert_eq!(journal.reconcile(), Ok(2));

    // An earlier release has recorded it without reading it.
    let mut journal = Journal::new();
    let older = journal.older_log(&line(&marked_event("TT_NEVER_READ")));
    journal.record_as_an_earlier_release(&older);
    journal.reconcile().expect("goes on");
    fs::remove_file(&older).expect("delete");
    journal.assert_refused(state, "new delivery.outbox_path");
}

/// A copy in its place can hold something else, which would not be read.
#[test]
fn a_replaced_rotated_log_is_refused() {
    let mut journal = Journal::new();
    let copy = [
        fs::read(&journal.rotated).expect("log"),
        line(&marked_event("TT_EDITED")),
    ];
    let aside = journal._temp.path().join("aside");
    fs::write(&aside, copy.concat()).expect("edited copy");
    fs::rename(&aside, &journal.rotated).expect("replace");
    journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
}

/// Everything in it is in the outbox, so nothing is passed over.
#[test]
fn a_true_copy_of_a_log_that_was_read_takes_its_place() {
    let mut journal = Journal::new();
    let aside = journal._temp.path().join("aside");
    fs::copy(&journal.rotated, &aside).expect("copy");
    fs::rename(&aside, &journal.rotated).expect("replace");
    assert_eq!(journal.reconcile(), Ok(0));
    // It is a log like any other now, and is deleted once there are enough later ones.
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!((report.pruned, report.protected), (1, 0), "{report:?}");
}

/// The cursor is past such a file, so its events would never be sent.
#[test]
fn an_unknown_log_before_the_cursor_is_refused_until_a_new_outbox_reads_it() {
    let unread = marked_event("TT_UNREAD");
    let whole = line(&unread);
    for text in [&whole[..], &whole[..whole.len() / 2], b"{\"other\":1}\n"] {
        let mut journal = Journal::new();
        journal.older_log(&[&fs::read(&journal.rotated).expect("log"), text].concat());
        journal.assert_refused("events-2020-01-01.jsonl", "Set a new delivery.outbox_path");
        journal.assert_refused("not all of it was read", "its unread events are never sent");
    }
    let mut journal = Journal::new();
    let older = journal.older_log(&whole);
    journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
    journal.outbox = Outbox::open(named_private_outbox_path(&journal._temp, "new")).expect("new");
    assert_eq!(journal.reconcile(), Ok(3));
    assert!(journal.is_pending(&unread));
    // The other way: the old outbox goes on without the file.
    journal.outbox = Outbox::open(&journal.outbox_path).expect("old");
    fs::rename(older, journal._temp.path().join("aside")).expect("move away");
    assert_eq!(journal.reconcile(), Ok(0));
}

/// Releases up to 0.9.0-rc.1 recorded such a file and never read it. That is told once
/// and stops nothing.
#[test]
fn a_log_that_an_earlier_release_passed_over_is_told_once() {
    // One with nothing in it, or read before outboxes stored where events came from,
    // is not told.
    for (case, told) in [("unread", 1), ("empty", 0), ("read", 0)] {
        let mut journal = Journal::new();
        let older = journal.older_log(&match case {
            "unread" => line(&marked_event("TT_PASSED_OVER")),
            "empty" => Vec::new(),
            _ => fs::read(&journal.rotated).expect("log"),
        });
        journal.record_as_an_earlier_release(&older);
        for expected in [told, 0] {
            assert_eq!(journal.settle().unread.len(), expected);
        }
        let next = journal.write();
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&next));
        assert!(older.exists());
    }
}

/// The clock was ahead and is right again. Every later log still sorts after the ones
/// there are, so none turns up before the cursor.
#[test]
fn a_clock_that_went_back_hides_no_log() {
    for keep in [None, Some(4), Some(5)] {
        let mut journal = Journal::new();
        let ahead = journal._temp.path().join("events-2099-12-31.jsonl");
        fs::rename(&journal.rotated, ahead).expect("rotated by a wrong clock");
        journal.reconcile().expect("the same file");
        let mut events = Vec::new();
        for _ in 0..4 {
            if let Some(keep) = keep {
                events.push(journal.write_best_effort(keep).expect("event"));
            } else {
                events.push(journal.write());
                assert_eq!(journal.reconcile(), Ok(1));
            }
        }
        journal.reopen();
        journal.reconcile().expect("durable again");
        assert!(events.iter().all(|event| journal.is_pending(event)));
        let files = journal.files();
        let name = files[files.len() - 2].path.file_name().expect("name");
        assert_eq!(name, "events-2099-12-31.4.jsonl");
    }
}

/// Restored in place from an older backup, or edited.
#[test]
fn a_shortened_or_changed_log_is_refused() {
    let mut journal = Journal::new();
    let whole = fs::read(&journal.log_path).expect("log");
    fs::write(&journal.log_path, &whole[..whole.len() / 2]).expect("shorter");
    journal.assert_refused("truncated", "new delivery.outbox_path");
    let mut changed = whole.clone();
    changed[40] ^= 1;
    fs::write(&journal.log_path, changed).expect("changed");
    journal.assert_refused("integrity check failed", "new delivery.outbox_path");
    let other = journal._temp.path().join("other.jsonl");
    fs::write(&other, &whole).expect("other log");
    let error = journal.outbox.reconcile_jsonl(&other, SINKS);
    let error = error.expect_err("another log path").to_string();
    assert!(
        error.contains("has changed. Set it back or set a new delivery.outbox_path"),
        "{error}"
    );
}

/// Killed while it pruned: before the file was deleted, and after, when a new file has
/// taken its identity. This one stays on disk, but all of it is read.
#[test]
fn a_prune_that_was_interrupted_hides_no_event() {
    for deleted in [false, true] {
        let mut journal = Journal::new();
        let old = journal.identity(&journal.rotated);
        assert!(mark_generation_prune_pending(&mut journal.outbox.connection, &old).expect("mark"));
        if deleted {
            fs::remove_file(&journal.rotated).expect("deleted");
        }
        let event = journal.write();
        if deleted {
            let active = journal.reuse();
            let sql = "UPDATE journal_generations SET lifecycle = 'prune_pending', pruned_at = NULL WHERE generation_id = ?1";
            let changed = journal.outbox.connection.execute(sql, [&active]);
            assert_eq!(changed.expect("interrupted"), 1);
        }
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&event));
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 0);
        assert!(report.warnings.is_empty(), "{report:?}");
        let last = journal.write();
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&last));
        let report = journal
            .outbox
            .prune_eligible_rotations(&journal.log_path, 0);
        assert_eq!(report.protected, usize::from(deleted), "{report:?}");
        if deleted {
            // As documented, someone can delete it.
            let files = journal.files();
            fs::remove_file(&files[files.len() - 2].path).expect("delete by hand");
            assert_eq!(journal.reconcile(), Ok(0));
        }
    }
}

/// Windows does not delete a file that a reader holds open without sharing that.
#[cfg(windows)]
#[test]
fn a_rotated_log_that_cannot_be_deleted_is_deleted_later() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut journal = Journal::new();
    let reader = fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(&journal.rotated)
        .expect("reader");
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!(report.pruned, 0);
    assert!(!report.warnings.is_empty() && journal.rotated.exists());
    let event = journal.write();
    assert_eq!(journal.reconcile(), Ok(1));
    assert!(journal.is_pending(&event));
    drop(reader);
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!((report.pruned, report.warnings.len()), (2, 0), "{report:?}");
    assert!(!journal.rotated.exists());
}

/// Best-effort delivery deletes logs that the outbox still has as present. A release
/// that took free counters again could put a new file with such an identity here.
#[test]
fn an_unread_log_with_the_identity_of_a_recorded_one_is_refused() {
    let mut journal = Journal::new();
    let older = journal.older_log(&line(&marked_event("TT_UNREAD")));
    journal.record_as_an_earlier_release(&older);
    journal.add_stale_origin(&older);
    journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
}

/// It is read, and deleted like any other once there are enough later ones.
#[test]
fn a_later_log_with_the_identity_of_a_recorded_one_is_pruned_like_any_other() {
    let mut journal = Journal::new();
    let event = journal.write();
    let active = journal.log_path.clone();
    journal.record_as_an_earlier_release(&active);
    journal.add_stale_origin(&active);
    assert_eq!(journal.reconcile(), Ok(1));
    assert!(journal.is_pending(&event));
    journal.write();
    journal.reconcile().expect("ingest");
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!((report.pruned, report.protected), (3, 0), "{report:?}");
}

/// The message says which line. Without it, all other events are read, before and after
/// it, as long as the file stays the same one.
#[test]
fn a_damaged_or_empty_line_can_be_deleted_as_told() {
    for damaged in ["\n", "{\"timestamp\":\"20\n", "\u{0}\u{0}\n"] {
        for rotated in [false, true] {
            let mut journal = Journal::new();
            let events = [(); 2].map(|()| marked_event("TT_BESIDE"));
            let path = journal.log_path.clone();
            let read = fs::read(&path).expect("log");
            let [first, second] = events.each_ref().map(line);
            let log = [&read[..], &first, damaged.as_bytes(), &second].concat();
            fs::write(&path, log).expect("damaged log");
            let last = rotated.then(|| journal.write());
            let files = journal.files();
            let file = &files[files.len() - 1 - usize::from(rotated)].path;
            let name = file.file_name().expect("name").to_string_lossy();
            let place = format!("{name} line 3 is damaged or empty");
            journal.assert_refused(&place, "A new outbox does not help");
            let mut new =
                Outbox::open(named_private_outbox_path(&journal._temp, "new")).expect("new");
            let error = new.reconcile_jsonl(&journal.log_path, SINKS);
            assert!(error.expect_err("refused").to_string().contains(&place));

            fs::write(file, [&read[..], &first, &second].concat()).expect("line deleted");
            assert_eq!(journal.reconcile(), Ok(2 + usize::from(rotated)));
            assert!(
                events
                    .iter()
                    .chain(&last)
                    .all(|event| journal.is_pending(event))
            );
        }
    }
}

/// The check before a write reads the same lines and says the same.
#[test]
fn a_damaged_line_is_also_named_before_a_write() {
    let journal = Journal::new();
    let read = fs::read(&journal.log_path).expect("log");
    fs::write(&journal.log_path, [&read[..], b"\n"].concat()).expect("empty line");
    let next = event3_durable_batch(&[marked_event("TT_NEXT")]).expect("batch");
    let limits = capacity_limits(100, 1 << 20);
    let checked =
        journal
            .outbox
            .check_capacity_for_payloads(&journal.log_path, &next.payloads, limits);
    let error = checked.expect_err("refused").to_string();
    let place = format!("events.jsonl byte {} is damaged or empty", read.len());
    assert!(
        error.contains(&place) && error.contains("does not help"),
        "{error}"
    );
}

/// The end of a log that was read is enough to know it again.
#[test]
fn a_log_that_was_read_is_not_read_again() {
    let mut journal = Journal::new();
    // Longer than what is looked at first.
    let mut long = marked_event("TT_LONG");
    long.tags = vec!["x".repeat(500); 200];
    append_jsonl_events(&journal.log_path, &[long]).expect("long event");
    journal.reconcile().expect("ingest");
    journal.write();
    journal.reconcile().expect("ingest");
    let before = GENERATIONS_READ.get();
    assert_eq!(journal.reconcile(), Ok(0));
    assert_eq!(GENERATIONS_READ.get() - before, 1, "only the active log");
}

/// What was changed in the rotated log, which was read: an event added, a change that
/// makes it longer or not, and the start of an event added.
fn changes(whole: &str) -> [String; 4] {
    let edit = |to| whole.replacen("\"shell\"", to, 1);
    let changes = [
        [whole, &line_text(&marked_event("TT_ADDED"))].concat(),
        edit("\"shells\""),
        edit("\"shelf\""),
        [whole, "{\"timest"].concat(),
    ];
    assert!(changes.iter().all(|changed| changed != whole));
    changes
}

/// It is the same file and starts as it did, but the outbox does not have all of it.
#[test]
fn what_is_changed_in_a_log_that_was_read_is_not_passed_over() {
    for index in 0..4 {
        let mut journal = Journal::new();
        let whole = fs::read_to_string(&journal.rotated).expect("log");
        fs::write(&journal.rotated, &changes(&whole)[index]).expect("change in place");
        journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
    }
    // An event that the outbox has from another file is not lost.
    let mut journal = Journal::new();
    let both = [&journal.rotated, &journal.log_path].map(|path| fs::read(path).expect("log"));
    fs::write(&journal.rotated, both.concat()).expect("known event added");
    let before = GENERATIONS_READ.get();
    assert_eq!(journal.reconcile(), Ok(0));
    assert_eq!(journal.reconcile(), Ok(0));
    assert_eq!(GENERATIONS_READ.get() - before, 3, "read in full once");
}

/// What the end of a log does not show: another content of the same length before it.
/// Such a file is at least never deleted.
#[test]
fn a_log_that_was_changed_before_its_end_is_not_pruned() {
    let mut journal = Journal::new();
    let first = fs::read_to_string(&journal.log_path).expect("log");
    append_jsonl_events(&journal.log_path, &[marked_event("TT_LAST")]).expect("event");
    journal.reconcile().expect("ingest");
    let name = journal.write();
    assert_eq!(journal.reconcile(), Ok(1));
    assert!(journal.is_pending(&name));
    let files = journal.files();
    let path = &files[files.len() - 2].path;
    let whole = fs::read_to_string(path).expect("log");
    assert!(whole.starts_with(&first));
    let changed = whole.replacen("\"shell\"", "\"shelf\"", 1);
    assert_ne!(changed, whole);
    fs::write(path, changed).expect("change in place");
    assert_eq!(journal.reconcile(), Ok(0));
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!((report.pruned, report.warnings.len()), (1, 1), "{report:?}");
    assert!(path.exists());
}

/// Killed while it deleted a log. If that has happened, a new log can have the identity,
/// so the note that it was to be deleted does not say that this one was read.
#[test]
fn a_log_with_the_identity_of_an_interrupted_prune_is_not_passed_over() {
    let interrupted = || {
        let mut journal = Journal::new();
        let id = journal.identity(&journal.rotated);
        let marked = mark_generation_prune_pending(&mut journal.outbox.connection, &id);
        assert!(marked.expect("mark"));
        journal
    };
    for index in 0..4 {
        let mut journal = interrupted();
        let whole = fs::read_to_string(&journal.rotated).expect("log");
        fs::write(&journal.rotated, &changes(&whole)[index]).expect("another content");
        journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
    }
    // It was not deleted yet, so that is done now.
    let mut journal = interrupted();
    assert_eq!(journal.reconcile(), Ok(0));
    let report = journal
        .outbox
        .prune_eligible_rotations(&journal.log_path, 0);
    assert_eq!((report.pruned, report.protected), (1, 0), "{report:?}");
}

/// Best-effort delivery was killed after it had renamed the log and before there was a
/// new one. All files are there, also when one has the identity of a deleted one.
#[test]
fn a_rotation_that_was_interrupted_does_not_stop_durable_delivery() {
    for (rotations, reused) in [(1, true), (2, true), (3, true), (2, false)] {
        let mut journal = Journal::new();
        let events = (0..rotations).map(|_| {
            let event = journal.write_best_effort(5).expect("event");
            if reused {
                journal.reuse();
            }
            event
        });
        let events = events.collect::<Vec<_>>();
        faults::set(&[Fault::Rotated]);
        journal.write_best_effort(5).expect_err("killed");
        assert!(!journal.log_path.exists());
        assert_eq!(journal.reconcile(), Ok(rotations));
        assert!(events.iter().all(|event| journal.is_pending(event)));
        let next = journal.write();
        assert_eq!(journal.reconcile(), Ok(1));
        assert!(journal.is_pending(&next));
    }
    // One in the middle is missing.
    let mut journal = Journal::new();
    for _ in 0..3 {
        journal.write_best_effort(5).expect("event");
        journal.reuse();
    }
    faults::set(&[Fault::Rotated]);
    journal.write_best_effort(5).expect_err("killed");
    let files = journal.files();
    fs::remove_file(&files[files.len() - 2].path).expect("delete");
    journal.assert_refused("reappeared as", "Set a new delivery.outbox_path");
}

/// The log that was read last is the oldest one left, so nothing is missing.
#[test]
fn as_many_best_effort_rotations_as_are_kept_lose_nothing() {
    for keep in [1, 2, 3, 5] {
        let mut journal = Journal::new();
        let rows = journal.waiting_rows();
        let events = (0..keep).map(|_| journal.write_best_effort(keep).expect("event"));
        let events = events.collect::<Vec<_>>();
        assert_eq!(journal.files().len(), keep + 1);
        journal.reopen();
        assert_eq!(journal.reconcile(), Ok(keep));
        assert!(events.iter().all(|event| journal.is_pending(event)));
        journal.assert_rows(&rows);
        // Later logs are written, read and deleted as before.
        for _ in 0..=keep {
            let next = journal.write();
            assert_eq!(journal.reconcile(), Ok(1));
            assert!(journal.is_pending(&next));
            journal
                .outbox
                .prune_eligible_rotations(&journal.log_path, keep);
        }
        assert_eq!(journal.files().len(), keep + 1);
        journal.assert_rows(&rows);
    }
}

/// The log that was read last is deleted then, so a new outbox is needed. What waits in
/// the old one stays there.
#[test]
fn one_more_best_effort_rotation_needs_a_new_outbox() {
    for keep in [1, 2, 3, 5] {
        let mut journal = Journal::new();
        let rows = journal.waiting_rows();
        let mut events = Vec::new();
        for _ in 0..=keep {
            events.push(journal.write_best_effort(keep).expect("event"));
        }
        journal.reopen();
        // Another file can have its identity by now, which is refused as well.
        journal.assert_refused("", "Set a new delivery.outbox_path");
        journal.assert_rows(&rows);
        let new = named_private_outbox_path(&journal._temp, "new");
        journal.outbox = Outbox::open(new).expect("new outbox");
        assert_eq!(journal.reconcile(), Ok(keep + 1));
        assert!(events.iter().all(|event| journal.is_pending(event)));
        journal.reopen();
        journal.assert_rows(&rows);
    }
}

/// Its new end was read from that very place, but more was read behind it, so what is
/// before can be another event.
#[test]
fn a_shorter_log_that_ends_with_a_recorded_event_is_not_passed_over() {
    let mut journal = Journal::new();
    let first = fs::read(&journal.log_path).expect("log");
    let [other, second, third] =
        ["TT_ROTATION_SECOND_26", "TT_B", "TT_C"].map(|name| line(&marked_event(name)));
    assert_eq!(other.len(), first.len());
    fs::write(&journal.log_path, [&first[..], &second, &third].concat()).expect("log");
    assert_eq!(journal.reconcile(), Ok(2));
    journal.write();
    assert_eq!(journal.reconcile(), Ok(1));
    let files = journal.files();
    let rotated = &files[files.len() - 2].path;
    fs::write(rotated, [other, second].concat()).expect("change in place");
    journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
}

fn told_logs(journal: &Journal) -> i64 {
    let sql = "SELECT count(*) FROM meta WHERE key GLOB 'unread_log:*'";
    let count = journal
        .outbox
        .connection
        .query_row(sql, [], |row| row.get(0));
    count.expect("count")
}

/// What was told holds for the file as it was, and no longer than it is there.
#[test]
fn a_passed_over_log_is_told_again_once_it_has_changed() {
    let mut journal = Journal::new();
    let mut text = line(&marked_event("TT_PASSED_OVER"));
    let older = journal.older_log(&text);
    journal.record_as_an_earlier_release(&older);
    assert_eq!(journal.settle().unread.len(), 1);
    text.extend(line(&marked_event("TT_ADDED")));
    fs::write(&older, text).expect("event added");
    for expected in [1, 0] {
        assert_eq!(journal.settle().unread.len(), expected);
        assert_eq!(told_logs(&journal), 1);
    }
    // A later log has its identity.
    let next = marked_event("TT_REUSED");
    fs::write(&older, line(&next)).expect("new content");
    journal.write();
    fs::rename(&older, &journal.log_path).expect("active log");
    journal.reconcile().expect("a new file");
    assert!(journal.is_pending(&next));
    assert_eq!(told_logs(&journal), 0);
}

/// Only a log that is recorded as there can be one that an earlier release passed over.
#[test]
fn an_unread_log_with_the_identity_of_an_interrupted_prune_needs_no_origins_to_be_refused() {
    let mut journal = Journal::new();
    let older = journal.older_log(&line(&marked_event("TT_UNREAD")));
    journal.record_as_an_earlier_release(&older);
    let id = journal.identity(&older);
    let marked = mark_generation_prune_pending(&mut journal.outbox.connection, &id);
    assert!(marked.expect("mark"));
    journal.assert_refused("not all of it was read", "Set a new delivery.outbox_path");
}
