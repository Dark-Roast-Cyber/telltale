//! Logs that sort before the one read last: known again, changed, or never read.

use super::*;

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
