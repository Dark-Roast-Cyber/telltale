use std::path::Path;

use tempfile::tempdir;

use super::{
    LocalJsonlSink, RotationConfig, cleanup_rotated_files, date_from_days_since_epoch, journal,
    maybe_rotate_with_mode, parse_rotated_name,
};
use crate::sink::jsonl::faults::{self, Fault};
use crate::sink::test_support::make_health_event;
use crate::sink::{EventSink, emit_events};

#[test]
fn local_jsonl_sink_appends_canonical_events() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    let sink = LocalJsonlSink::new(&log_path);
    let event = make_health_event();

    emit_events(&sink, &[event]).expect("emit events");

    let output = std::fs::read_to_string(log_path).expect("jsonl output");
    assert_eq!(output.lines().count(), 1);
    assert!(output.contains("\"event_type\":\"health\""));
}

#[test]
fn rotation_rotates_when_file_exceeds_max_size() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");

    // Write enough data to exceed 100 bytes.
    let big_event = make_health_event();
    let sink = LocalJsonlSink::with_rotation(
        &log_path,
        RotationConfig {
            max_size_bytes: 100,
            keep: 5,
        },
    );
    let rotated = || -> Vec<_> {
        std::fs::read_dir(log_path.parent().expect("parent"))
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("telltale-events-") && name.ends_with(".jsonl")
            })
            .collect()
    };
    emit_events(&sink, std::slice::from_ref(&big_event)).expect("first emit");
    // First emit should not rotate (file is new, under threshold).
    assert!(log_path.exists());
    assert!(rotated().is_empty(), "the first emit rotated a new file");

    // Write more events to exceed 100 bytes.
    emit_events(&sink, std::slice::from_ref(&big_event)).expect("second emit");
    emit_events(&sink, std::slice::from_ref(&big_event)).expect("third emit");

    // By now the file should have been rotated at least once.
    // The active file should still exist with fresh content.
    assert!(log_path.exists());
    assert!(
        !rotated().is_empty(),
        "expected at least one rotated file after exceeding max size"
    );
}

#[test]
fn non_durable_rotation_keeps_only_the_configured_number_of_generations() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    let sink = LocalJsonlSink::with_rotation(
        &log_path,
        RotationConfig {
            max_size_bytes: 1,
            keep: 1,
        },
    );
    let event = make_health_event();

    for _ in 0..4 {
        sink.emit(std::slice::from_ref(&event)).expect("emit event");
    }

    let generations = super::discover_jsonl_generations(&log_path).expect("discover files");
    assert!(generations.iter().any(|generation| generation.is_active));
    assert_eq!(
        generations
            .iter()
            .filter(|generation| !generation.is_active)
            .count(),
        1,
        "non-durable rotation must retain its existing keep policy"
    );
}

/// The events of each write, by the files that are left, oldest first.
fn kept_after_each_write(directory: &Path, archives: &[&str], keep: usize) -> Vec<Vec<usize>> {
    for name in archives {
        std::fs::write(directory.join(name), "{}\n").expect("archive");
    }
    let log_path = directory.join("telltale-events.jsonl");
    let rotation = RotationConfig {
        max_size_bytes: 1,
        keep,
    };
    let sink = LocalJsonlSink::with_rotation(&log_path, rotation);
    let events = [(); 14].map(|()| make_health_event());
    let kept = events.iter().map(|event| {
        sink.emit(std::slice::from_ref(event)).expect("emit event");
        let files = super::discover_jsonl_generations(&log_path).expect("discover files");
        let files = files.iter().map(|file| std::fs::read_to_string(&file.path));
        let found = files.filter_map(|text| {
            let text = text.expect("log");
            events
                .iter()
                .position(|event| text.contains(&event.event_id))
        });
        found.collect()
    });
    kept.collect()
}

/// The counters of the day go past 9 and the first names become free again.
#[test]
fn rotation_deletes_the_oldest_archive() {
    let newest = |count: usize| (count.saturating_sub(2)..=count).collect::<Vec<_>>();
    for archives in [
        &[][..],
        // The clock was ahead for a time.
        &["telltale-events-2999-01-01.jsonl"],
        &[
            "telltale-events-2999-01-01.2.jsonl",
            "telltale-events-2999-01-01.9.jsonl",
        ],
    ] {
        let temp = tempdir().expect("tempdir");
        let kept = kept_after_each_write(temp.path(), archives, 2);
        for (count, kept) in kept.into_iter().enumerate() {
            assert_eq!(kept, newest(count), "{archives:?}: write {count}");
        }
    }
}

/// No file can come after this one. The log grows, and nothing is lost or replaced.
#[test]
fn a_log_that_cannot_be_rotated_is_still_written() {
    let temp = tempdir().expect("tempdir");
    let last = format!("telltale-events-2999-01-01.{}.jsonl", usize::MAX);
    let kept = kept_after_each_write(temp.path(), &[&last], 2);
    assert_eq!(kept.len(), 14);
    let log = std::fs::read_to_string(temp.path().join("telltale-events.jsonl")).expect("log");
    assert_eq!(log.lines().count(), 14);
    assert_eq!(
        std::fs::read(temp.path().join(last)).expect("archive"),
        b"{}\n"
    );
}

/// A directory is never deleted, and its name is not used again.
#[test]
fn rotation_goes_on_beside_a_directory_with_a_name_of_the_pattern() {
    let temp = tempdir().expect("tempdir");
    let directory = temp.path().join("telltale-events-2999-01-01.1.jsonl");
    std::fs::create_dir(&directory).expect("directory");
    let log_path = temp.path().join("telltale-events.jsonl");
    let rotation = RotationConfig {
        max_size_bytes: 1,
        keep: 1,
    };
    let sink = LocalJsonlSink::with_rotation(&log_path, rotation);
    for _ in 0..4 {
        sink.emit(&[make_health_event()]).expect("emit event");
    }
    let names = super::rotated_entries(&log_path).expect("names");
    let names = names.iter().map(|entry| (entry.counter, entry.is_file));
    assert_eq!(names.collect::<Vec<_>>(), [(1, false), (4, true)]);
}

#[test]
fn reopening_non_durable_sink_appends_without_changing_rotation_policy() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    let event = make_health_event();
    let rotation = RotationConfig {
        max_size_bytes: 10_000,
        keep: 2,
    };
    LocalJsonlSink::with_rotation(&log_path, rotation.clone())
        .emit(std::slice::from_ref(&event))
        .expect("first process emit");
    drop(LocalJsonlSink::with_rotation(&log_path, rotation).emit(&[event]));

    let contents = std::fs::read_to_string(&log_path).expect("reopened JSONL");
    assert_eq!(contents.lines().count(), 2);
    assert_eq!(
        super::discover_jsonl_generations(&log_path)
            .expect("discover reopened files")
            .iter()
            .filter(|generation| !generation.is_active)
            .count(),
        0
    );
}

#[test]
fn rotation_disabled_does_not_rotate() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    let sink = LocalJsonlSink::with_rotation(&log_path, RotationConfig::disabled());

    let event = make_health_event();
    for _ in 0..10 {
        emit_events(&sink, std::slice::from_ref(&event)).expect("emit");
    }

    // Active file should exist and be large (no rotation).
    let size = std::fs::metadata(&log_path).expect("metadata").len();
    assert!(size > 1000, "file should be large without rotation");

    // No rotated files should exist.
    let parent = log_path.parent().expect("parent");
    let rotated: Vec<_> = std::fs::read_dir(parent)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("telltale-events-") && name.ends_with(".jsonl")
        })
        .collect();
    assert!(rotated.is_empty(), "no rotated files when disabled");
}

/// The log with `last` after one event, once another event was written.
fn written_after(last: &[u8]) -> (Result<(), String>, Vec<u8>, [Vec<u8>; 2]) {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let lines = [make_health_event(), make_health_event()]
        .map(|event| super::serialize_jsonl_events(&[event]).expect("line"));
    std::fs::write(&log_path, [&lines[0], last].concat()).expect("log");
    let result = LocalJsonlSink::new(&log_path).emit_canonical_jsonl_bytes(&lines[1], false);
    let log = std::fs::read(&log_path).expect("log");
    (result.map_err(|error| error.to_string()), log, lines)
}

/// The start of a record with every member that a release can put there.
const START: &str = r#"{"timestamp":"2026-04-30T23:59:59.000Z","event_time":"at \"nöon\"","observed_at":"2026-04-30T23:59:59.000Z","ingested_at":"2026-04-30T23:59:59.000Z","time_source":"override","time_confidence":"low","time_override_reason":"unparseable_source_timestamp","schema_version":"3.0","event_id":"tellt"#;

/// A process that ended while it wrote leaves part of a record, of any length.
#[test]
fn an_unfinished_last_record_is_removed() {
    let line = super::serialize_jsonl_events(&[make_health_event()]).expect("line");
    let written = &line[..line.len() - 2];
    // The rest of a record is not looked at, so a few places there are enough.
    let early = (1..=400).step_by(3).map(|length| &written[..length]);
    let late = [written.len() / 2, written.len()].map(|length| &written[..length]);
    let start = START.as_bytes();
    let every = (1..=start.len()).map(|length| &start[..length]);
    for last in early.chain(late).chain(every) {
        let (result, log, [first, next]) = written_after(last);
        let shown = String::from_utf8_lossy(last);
        result.unwrap_or_else(|error| panic!("{shown}: {error}"));
        assert!(log == [first, next].concat(), "{shown}");
    }
}

/// It starts like a record, but no release wrote it.
#[test]
fn a_last_line_that_contradicts_a_record_is_kept() {
    for (right, wrong) in [
        (
            "2026-04-30T23:59:59.000Z\",\"event_time",
            "not-a-date\",\"foreign",
        ),
        ("2026-04-30", "2026-04-31"),
        ("2026-04-30T", "2026-04-30 "),
        ("2026-04-30T23:59:59.000Z", "2026-04-30T23:59:59Z"),
        ("event_time", "level"),
        ("observed_at", "foreign"),
        ("observed_at\":\"2026", "observed_at\":\"x"),
        ("\"observed_at", " \"observed_at"),
        ("override\"", "elsewhere\""),
        ("low", "0.5"),
        ("unparseable", "other"),
        ("3.0", "2.0"),
        (":\"3.0", ":3"),
    ] {
        let last = START.replacen(right, wrong, 1);
        assert_ne!(last, START);
        let end = last.find(wrong).expect("wrong") + wrong.len();
        for last in [&last, &last[..end]] {
            let (result, log, [first, _]) = written_after(last.as_bytes());
            let error = result.expect_err(last);
            assert!(
                error.contains("bytes that are no Telltale record"),
                "{error}"
            );
            assert!(log == [&first, last.as_bytes()].concat(), "{last}");
        }
    }
}

/// Some editors leave out the last line end.
#[test]
fn a_whole_last_record_without_a_line_end_is_kept() {
    let line = super::serialize_jsonl_events(&[make_health_event()]).expect("line");
    let (result, log, [first, next]) = written_after(&line[..line.len() - 1]);
    result.expect("a later event is written");
    assert!(log == [first, line, next].concat());
}

/// Nobody can say what these are, so they are neither removed nor made records.
#[test]
fn anything_else_at_the_end_is_kept_and_refused() {
    let line = super::serialize_jsonl_events(&[make_health_event()]).expect("line");
    let whole = &line[..line.len() - 1];
    let unknown_id = String::from_utf8(whole.to_vec())
        .expect("text")
        .replace("telltale-", "other-");
    let mut huge = br#"{"timestamp":""#.to_vec();
    huge.resize(telltale_schema::event::EVENT3_MAX_INPUT_BYTES + 100, b'x');
    for last in [
        b"{}".as_slice(),
        b"12",
        b"text",
        b"{\"event_type\":\"partial\"",
        b"{\"timestamp\":\"\xff",
        b"\0\0\0\0",
        &[&line[..40], b"\0\0"].concat(),
        &[whole, b"\r"].concat(),
        &[whole, whole].concat(),
        unknown_id.as_bytes(),
        &huge,
    ] {
        let (result, log, [first, _]) = written_after(last);
        let error = result.expect_err("refused");
        let shown = String::from_utf8_lossy(&last[..last.len().min(60)]).into_owned();
        let place = if last.len() > 1 << 20 {
            "the last line".to_owned()
        } else {
            format!("to its first {} bytes", first.len())
        };
        assert!(error.contains(&place), "{shown}: {error}");
        assert!(log == [&first, last].concat(), "{shown}: the log changed");
    }
}

/// A power loss can leave zeros where a record was to be. The message says what they
/// are and what to do, and doing that is enough.
#[test]
fn zero_bytes_at_the_end_are_kept_until_someone_cuts_them_off() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let sink = LocalJsonlSink::new(&log_path);
    sink.emit(&[make_health_event()]).expect("first event");
    let whole = std::fs::read(&log_path).expect("log");
    let damaged = [&whole[..], &[0; 4096]].concat();
    std::fs::write(&log_path, &damaged).expect("zeros");
    let error = sink.emit(&[make_health_event()]).expect_err("refused");
    let error = error.to_string();
    let advice = format!("cut the original to its first {} bytes", whole.len());
    for text in ["4096 zero bytes, as after a power loss", &advice] {
        assert!(error.contains(text), "{error}");
    }
    assert!(std::fs::read(&log_path).expect("log") == damaged);

    std::fs::write(&log_path, &whole).expect("cut as told");
    sink.emit(&[make_health_event()]).expect("goes on");
    assert!(std::fs::read(&log_path).expect("log").starts_with(&whole));
}

/// A full disk: some whole records of a batch were written, then part of one.
#[test]
fn a_write_that_fails_halfway_leaves_nothing() {
    let events = [(); 3].map(|()| make_health_event());
    let batch = super::serialize_jsonl_events(&events).expect("batch");
    let first = batch.iter().position(|byte| *byte == b'\n').expect("line") + 1;
    for written in [0, 10, first, first + 10, batch.len()] {
        let temp = tempdir().expect("tempdir");
        let log_path = temp.path().join("telltale-events.jsonl");
        let sink = LocalJsonlSink::new(&log_path);
        sink.emit(&[make_health_event()]).expect("first event");
        let before = std::fs::read(&log_path).expect("log");
        faults::set(&[Fault::Write(written)]);
        let error = sink.emit(&events).expect_err("failed write");
        let error = error.downcast_ref::<std::io::Error>().expect("I/O error");
        assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
        assert!(std::fs::read(&log_path).expect("log") == before);
        sink.emit(&events).expect("there is room again");
        assert!(std::fs::read(&log_path).expect("log") == [before, batch.clone()].concat());
    }
}

/// What cannot be undone at once is put right by the next write.
#[test]
fn a_log_that_cannot_be_cut_back_is_repaired_later() {
    for undo in [Fault::Truncate, Fault::Sync] {
        let temp = tempdir().expect("tempdir");
        let log_path = temp.path().join("telltale-events.jsonl");
        let sink = LocalJsonlSink::new(&log_path);
        sink.emit(&[make_health_event()]).expect("first event");
        let before = std::fs::read(&log_path).expect("log");
        let next = super::serialize_jsonl_events(&[make_health_event()]).expect("line");
        faults::set(&[Fault::Write(30), undo]);
        sink.emit_canonical_jsonl_bytes(&next, false)
            .expect_err("failed write");
        // The repair can fail too. Then nothing is written, and it is tried again.
        std::fs::write(&log_path, [&before, &next[..30]].concat()).expect("cut line");
        faults::set(&[undo]);
        sink.emit_canonical_jsonl_bytes(&next, false)
            .expect_err("failed repair");
        faults::set(&[]);
        sink.emit_canonical_jsonl_bytes(&next, false)
            .expect("repaired");
        assert!(std::fs::read(&log_path).expect("log") == [before, next].concat());
    }
}

/// After a failed sync the bytes can be stored, and a reader can have seen them.
#[test]
fn a_failed_sync_is_told_and_removes_nothing() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let batch = super::serialize_jsonl_events(&[make_health_event()]).expect("line");
    faults::set(&[Fault::Sync]);
    let sink = LocalJsonlSink::new(&log_path);
    sink.emit_canonical_jsonl_bytes(&batch, false)
        .expect_err("failed sync");
    assert!(std::fs::read(&log_path).expect("log") == batch);
}

#[test]
fn empty_batch_does_not_create_or_rotate_jsonl() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("logs/telltale-events.jsonl");
    LocalJsonlSink::with_rotation(
        &log_path,
        RotationConfig {
            max_size_bytes: 1,
            keep: 1,
        },
    )
    .emit(&[])
    .expect("empty batch");
    // Nothing is written, not even the log directory or a lock file.
    assert!(!log_path.parent().expect("parent").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_active_name_fails_before_rotation() {
    use std::fs;
    use std::os::unix::ffi::OsStringExt;

    let temp = tempdir().expect("tempdir");
    let name = std::ffi::OsString::from_vec(b"events-\xff.jsonl".to_vec());
    let path = temp.path().join(name);
    fs::write(&path, b"{}\n").expect("active log");
    let error = LocalJsonlSink::with_rotation(
        &path,
        RotationConfig {
            max_size_bytes: 1,
            keep: 1,
        },
    )
    .emit(&[make_health_event()])
    .expect_err("non-UTF-8 rotation must fail closed");
    assert!(error.to_string().contains("UTF-8"));
    assert_eq!(fs::read(&path).expect("active log"), b"{}\n");
    assert_eq!(fs::read_dir(temp.path()).expect("directory").count(), 1);

    let valid = temp.path().join("events.jsonl");
    fs::write(&valid, b"{}\n").expect("valid active log");
    let unrelated = temp
        .path()
        .join(std::ffi::OsString::from_vec(b"unrelated-\xff".to_vec()));
    fs::write(&unrelated, b"unrelated").expect("unrelated file");
    LocalJsonlSink::with_rotation(
        &valid,
        RotationConfig {
            max_size_bytes: 1,
            keep: 1,
        },
    )
    .emit(&[make_health_event()])
    .expect("unrelated non-UTF-8 name must be ignored");
    assert!(fs::read(&valid).expect("valid active log").ends_with(b"\n"));
    assert!(unrelated.exists(), "unrelated non-UTF-8 file must remain");
}

#[test]
fn rotated_path_uses_date_and_extension() {
    let active = Path::new("/tmp/logs/telltale-events.jsonl");
    let rotated = journal::rotated_path(active, "2026-06-21", 0).expect("rotated path");
    assert_eq!(
        rotated,
        Path::new("/tmp/logs/telltale-events-2026-06-21.jsonl")
    );
}

#[test]
fn cleanup_deletes_oldest_beyond_keep() {
    let temp = tempdir().expect("tempdir");
    let active = temp.path().join("telltale-events.jsonl");
    // Create 5 rotated files with different dates.
    for date in [
        "2026-06-17",
        "2026-06-18",
        "2026-06-19",
        "2026-06-20",
        "2026-06-21",
    ] {
        let path = temp.path().join(format!("telltale-events-{date}.jsonl"));
        std::fs::write(&path, b"old").expect("write");
    }

    cleanup_rotated_files(&active, 3).expect("cleanup");

    // Should keep the 3 newest (by name sort): 19, 20, 21.
    let remaining: Vec<String> = std::fs::read_dir(temp.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("telltale-events-") && name.ends_with(".jsonl")
        })
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();

    assert_eq!(remaining.len(), 3);
    assert!(remaining.iter().any(|n| n.contains("2026-06-19")));
    assert!(remaining.iter().any(|n| n.contains("2026-06-20")));
    assert!(remaining.iter().any(|n| n.contains("2026-06-21")));
    assert!(!remaining.iter().any(|n| n.contains("2026-06-17")));
    assert!(!remaining.iter().any(|n| n.contains("2026-06-18")));
}

#[test]
fn cleanup_ignores_externally_managed_files() {
    let temp = tempdir().expect("tempdir");
    let active = temp.path().join("telltale-events.jsonl");

    // Built-in rotated file (should be managed).
    std::fs::write(
        temp.path().join("telltale-events-2026-06-21.jsonl"),
        b"builtin",
    )
    .expect("write");

    // External logrotate file with different date format (should be ignored).
    std::fs::write(
        temp.path().join("telltale-events-20260621.jsonl"),
        b"external",
    )
    .expect("write");

    // Manual backup file (should be ignored).
    std::fs::write(
        temp.path().join("telltale-events-manual-backup.jsonl"),
        b"manual",
    )
    .expect("write");

    // Non-matching extension (should be ignored).
    std::fs::write(temp.path().join("telltale-events-2026-06-21.log"), b"log").expect("write");

    cleanup_rotated_files(&active, 0).expect("cleanup with keep=0");

    // Built-in file should be deleted.
    assert!(
        !temp
            .path()
            .join("telltale-events-2026-06-21.jsonl")
            .exists()
    );

    // External/manual files should be untouched.
    assert!(temp.path().join("telltale-events-20260621.jsonl").exists());
    assert!(
        temp.path()
            .join("telltale-events-manual-backup.jsonl")
            .exists()
    );
    assert!(temp.path().join("telltale-events-2026-06-21.log").exists());
}

#[test]
fn cleanup_orders_same_day_rotations_numerically() {
    let temp = tempdir().expect("tempdir");
    let active = temp.path().join("telltale-events.jsonl");

    // Create same-day files with counters that would sort wrong lexicographically.
    for counter in [1, 2, 10, 3] {
        let path = temp
            .path()
            .join(format!("telltale-events-2026-06-21.{counter}.jsonl"));
        std::fs::write(&path, b"old").expect("write");
    }
    // Also the base file (counter 0).
    std::fs::write(
        temp.path().join("telltale-events-2026-06-21.jsonl"),
        b"base",
    )
    .expect("write");

    // Keep 3: should keep the 3 newest by (date, counter).
    // Order: (2026-06-21, 0), (2026-06-21, 1), (2026-06-21, 2), (2026-06-21, 3), (2026-06-21, 10)
    // Keep: counter 2, 3, 10. Delete: 0, 1.
    cleanup_rotated_files(&active, 3).expect("cleanup");

    let remaining: Vec<String> = std::fs::read_dir(temp.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("telltale-events-") && name.ends_with(".jsonl")
        })
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();

    assert_eq!(remaining.len(), 3);
    // Should keep .2, .3, .10 (the 3 highest counters).
    assert!(remaining.iter().any(|n| n.contains(".2.")));
    assert!(remaining.iter().any(|n| n.contains(".3.")));
    assert!(remaining.iter().any(|n| n.contains(".10.")));
    // Should delete base (counter 0) and .1.
    assert!(
        !remaining
            .iter()
            .any(|n| n == "telltale-events-2026-06-21.jsonl")
    );
    assert!(!remaining.iter().any(|n| n.contains(".1.")));
}

#[test]
fn parse_rotated_name_matches_builtin_patterns() {
    // Base date-stamped file.
    assert_eq!(
        parse_rotated_name(
            "telltale-events-2026-06-21.jsonl",
            "telltale-events",
            "jsonl"
        ),
        Some(("2026-06-21".to_string(), 0))
    );

    // Counter file.
    assert_eq!(
        parse_rotated_name(
            "telltale-events-2026-06-21.3.jsonl",
            "telltale-events",
            "jsonl"
        ),
        Some(("2026-06-21".to_string(), 3))
    );

    // External logrotate format (YYYYMMDD, no hyphens) should NOT match.
    assert_eq!(
        parse_rotated_name("telltale-events-20260621.jsonl", "telltale-events", "jsonl"),
        None
    );

    // Manual backup should NOT match.
    assert_eq!(
        parse_rotated_name("telltale-events-manual.jsonl", "telltale-events", "jsonl"),
        None
    );

    // Non-matching extension should NOT match.
    assert_eq!(
        parse_rotated_name("telltale-events-2026-06-21.log", "telltale-events", "jsonl"),
        None
    );

    // Invalid date should NOT match.
    assert_eq!(
        parse_rotated_name(
            "telltale-events-2026-13-45.jsonl",
            "telltale-events",
            "jsonl"
        ),
        None
    );
}

#[test]
fn maybe_rotate_does_nothing_when_file_under_threshold() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    std::fs::write(&log_path, b"small").expect("write");

    let config = RotationConfig {
        max_size_bytes: 10_000,
        keep: 5,
    };
    maybe_rotate_with_mode(&log_path, &config, false).expect("rotate check");

    // File should still be the active file, unchanged.
    let content = std::fs::read_to_string(&log_path).expect("read");
    assert_eq!(content, "small");
}

#[test]
fn maybe_rotate_does_nothing_when_file_missing() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("nonexistent.jsonl");

    let config = RotationConfig {
        max_size_bytes: 100,
        keep: 5,
    };
    maybe_rotate_with_mode(&log_path, &config, false).expect("rotate check on missing file");
}

#[test]
fn date_from_days_since_epoch_matches_known_dates() {
    // 1970-01-01 = day 0
    assert_eq!(date_from_days_since_epoch(0), "1970-01-01");
    // 2026-06-21: days from 1970-01-01
    // 56 years * ~365.25 ≈ 20454 days. Let's verify with a known value.
    // 2026-01-01 = 20454 days since epoch (verified externally).
    // 2026-06-21 = 20454 + 31(jan) + 28(feb) + 31(mar) + 30(apr) + 31(may) + 21(jun) - 1
    //            = 20454 + 171 = 20625
    assert_eq!(date_from_days_since_epoch(20_625), "2026-06-21");
    // 2000-02-29 (leap day)
    // 2000-01-01 = 10957 days since epoch
    // 2000-02-29 = 10957 + 31 + 29 - 1 = 11016
    assert_eq!(date_from_days_since_epoch(11_016), "2000-02-29");
}

#[cfg(test)]
mod missing;
mod privacy;

/// A log shipper that opens the log without sharing its deletion. Telltale can still
/// add to the log and cut it. It cannot rename it, so that write fails, and the first
/// one after the reader is gone succeeds.
#[cfg(windows)]
#[test]
fn a_reader_without_delete_sharing_costs_no_event() {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_AND_WRITE: u32 = 1 | 2;
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let line = || super::serialize_jsonl_events(&[make_health_event()]).expect("line");
    let [first, second, third] = [line(), line(), line()];
    std::fs::write(&log_path, [&first[..], &first[..30]].concat()).expect("cut line");
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(READ_AND_WRITE)
        .open(&log_path)
        .expect("reader");

    let sink = LocalJsonlSink::new(&log_path);
    sink.emit_canonical_jsonl_bytes(&second, false)
        .expect("cut and add");
    faults::set(&[Fault::Write(30)]);
    sink.emit_canonical_jsonl_bytes(&third, false)
        .expect_err("failed write");
    let whole = [first, second].concat();
    assert!(std::fs::read(&log_path).expect("log") == whole);

    let rotation = RotationConfig {
        max_size_bytes: 1,
        keep: 1,
    };
    let rotating = LocalJsonlSink::with_rotation(&log_path, rotation);
    rotating
        .emit_canonical_jsonl_bytes(&third, false)
        .expect_err("the log cannot be renamed");
    assert!(std::fs::read(&log_path).expect("log") == whole);
    drop(reader);
    rotating
        .emit_canonical_jsonl_bytes(&third, false)
        .expect("rotated");
    let files = super::discover_jsonl_generations(&log_path).expect("files");
    let texts = files
        .iter()
        .map(|file| std::fs::read(&file.path).expect("log"));
    assert!(texts.collect::<Vec<_>>() == [whole, third]);
}
