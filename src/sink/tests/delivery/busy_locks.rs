//! What another process holds is waited for only while nothing was written.

use super::*;
use crate::file_lock::{SidecarLock, is_lock_busy};

/// A log during whose write another process takes the lock of `then`.
struct LockedMeanwhile {
    log: LocalJsonlSink,
    then: std::path::PathBuf,
    taken: Mutex<Option<SidecarLock>>,
}

impl EventSink for LockedMeanwhile {
    fn name(&self) -> &str {
        "locked-meanwhile"
    }

    fn emit(&self, events: &[Event]) -> Result<(), Box<dyn std::error::Error>> {
        self.log.emit(events)?;
        *self.taken.lock().unwrap() = Some(SidecarLock::acquire_lock_only(&self.then)?);
        Ok(())
    }

    fn emit_canonical_jsonl_bytes(
        &self,
        bytes: &[u8],
        is_told: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.log.emit_canonical_jsonl_bytes(bytes, is_told)?;
        *self.taken.lock().unwrap() = Some(SidecarLock::acquire_lock_only(&self.then)?);
        Ok(())
    }
}

fn log(path: &Path) -> LocalJsonlSink {
    LocalJsonlSink::with_rotation(path, RotationConfig::disabled())
}

fn add(sinks: &mut SinkSet, path: &Path, sink: Box<dyn EventSink + Send + Sync>) {
    sinks.add_canonical_first_write_path_with_rotation_and_keep(
        "jsonl",
        sink,
        path.to_path_buf(),
        None,
        None,
    );
}

fn lines(path: &Path) -> usize {
    fs::read_to_string(path).map_or(0, |text| text.lines().count())
}

#[test]
fn a_lock_met_after_the_first_of_two_logs_is_no_reason_to_write_again() {
    let directory = tempdir().unwrap();
    let paths = ["first.jsonl", "second.jsonl"].map(|name| directory.path().join(name));
    let events = [make_health_event()];
    let mut sinks = SinkSet::new();
    add(&mut sinks, &paths[0], Box::new(log(&paths[0])));
    add(&mut sinks, &paths[1], Box::new(log(&paths[1])));

    // Held from the start: nothing is written, so it can be tried again.
    fs::write(directory.path().join("second.jsonl.lock"), "").unwrap();
    let held = SidecarLock::acquire_lock_only(&paths[1]).unwrap();
    let error = sinks.write_canonical_best_effort(&events).unwrap_err();
    assert!(is_lock_busy(&*error), "{error}");
    assert!(is_lock_busy(&*sinks.refuse_if_held().unwrap_err()));
    assert_eq!(paths.each_ref().map(|path| lines(path)), [0, 0]);
    drop(held);
    sinks.write_canonical_best_effort(&events).unwrap();
    assert_eq!(paths.each_ref().map(|path| lines(path)), [1, 1]);

    // Taken once the first log is written.
    let mut sinks = SinkSet::new();
    let first = LockedMeanwhile {
        log: log(&paths[0]),
        then: paths[1].clone(),
        taken: Mutex::default(),
    };
    add(&mut sinks, &paths[0], Box::new(first));
    add(&mut sinks, &paths[1], Box::new(log(&paths[1])));
    let error = sinks.write_canonical_best_effort(&events).unwrap_err();
    assert!(!is_lock_busy(&*error), "{error}");
    assert_eq!(paths.each_ref().map(|path| lines(path)), [2, 1]);
}

#[test]
fn a_lock_met_between_the_log_and_the_outbox_is_no_reason_to_write_again() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut sinks = SinkSet::new();
    let sink = LockedMeanwhile {
        log: log(&path),
        then: path.clone(),
        taken: Mutex::default(),
    };
    add(&mut sinks, &path, Box::new(sink));
    sinks.enable_persistent_replay_with_capacity(
        directory.path().join("private-outbox/outbox.sqlite"),
        vec!["remote".to_string()],
        CapacityLimits::default(),
    );
    let error = sinks
        .persist_for_durable_replay(&[make_health_event()])
        .unwrap_err();
    let class = error.downcast_ref::<DeliveryError>().unwrap().class;
    assert_eq!(class, DeliveryErrorClass::DurableStorage);
    assert!(!is_lock_busy(&*error), "{error}");
    assert_eq!(lines(&path), 1);
}

/// Once the events are in the log and the outbox, another process that takes the
/// outbox does not make the rest of the delivery one to try again.
#[test]
fn a_lock_taken_after_the_durable_write_does_not_refuse_the_rest() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let outbox = directory.path().join("private-outbox/outbox.sqlite");
    let mut sinks = SinkSet::new();
    add(&mut sinks, &path, Box::new(log(&path)));
    sinks.enable_persistent_replay_with_capacity(
        outbox.clone(),
        vec!["remote".to_string()],
        CapacityLimits::default(),
    );
    let events = [make_health_event()];
    sinks.persist_for_durable_replay(&events).unwrap();
    let _held = SidecarLock::acquire_lock_only(&outbox).unwrap();
    assert!(sinks.deliver_best_effort(&events).unwrap().is_empty());
    assert_eq!(lines(&path), 1);
}

/// `delivery retry-blocked` holds the database without the lock beside it.
#[test]
fn a_database_another_process_holds_counts_as_a_busy_lock() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let outbox = directory.path().join("private-outbox/outbox.sqlite");
    let mut sinks = SinkSet::new();
    add(&mut sinks, &path, Box::new(log(&path)));
    sinks.enable_persistent_replay_with_capacity(
        outbox.clone(),
        vec!["remote".to_string()],
        CapacityLimits::default(),
    );
    sinks.persist_for_durable_replay(&[]).unwrap();
    let other = rusqlite::Connection::open(&outbox).unwrap();
    for hold in ["BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"] {
        other.execute_batch(hold).unwrap();
        let error = sinks
            .persist_for_durable_replay(&[make_health_event()])
            .unwrap_err();
        assert!(is_lock_busy(&*error), "{hold}: {error}");
        assert_eq!(lines(&path), 0);
        other.execute_batch("ROLLBACK").unwrap();
    }
    sinks
        .persist_for_durable_replay(&[make_health_event()])
        .unwrap();
    assert_eq!(lines(&path), 1);
}

/// The row stays as it was, so whoever tries again sends it again.
#[test]
fn a_result_that_cannot_be_recorded_is_no_reason_to_send_again() {
    for hold in ["BEGIN IMMEDIATE", "BEGIN; SELECT * FROM meta"] {
        for outcome in [
            ScriptedOutcome::Success,
            ScriptedOutcome::Failure(DeliveryErrorClass::TransportNoResponse),
        ] {
            let directory = tempdir().unwrap();
            let outbox = directory.path().join("private-outbox/outbox.sqlite");
            seed_pending(&outbox, &[&make_health_event()], &["remote"]).unwrap();
            let (sink, calls) = ScriptedDurableSink::new("remote", [outcome]);
            let sinks = durable_sink_set(&outbox, sink, retry_config(3, 100));
            let other = rusqlite::Connection::open(&outbox).unwrap();
            other.execute_batch(hold).unwrap();
            let error = sinks.deliver_durable().unwrap_err();
            assert_eq!(calls.lock().unwrap().len(), 1);
            assert!(!is_lock_busy(&*error), "{hold}: {error}");
        }
    }
}

#[test]
fn a_writer_of_the_database_is_found_without_waiting_or_creating_anything() {
    let directory = tempdir().unwrap();
    let outbox = directory.path().join("private-outbox/outbox.sqlite");
    let (sink, _) = ScriptedDurableSink::new("remote", []);
    let sinks = durable_sink_set(&outbox, sink, retry_config(3, 100));
    sinks.refuse_if_held().unwrap();
    assert!(!outbox.parent().unwrap().exists());

    drop(Outbox::open(&outbox).unwrap());
    let files = || fs::read_dir(outbox.parent().unwrap()).unwrap().count();
    let before = files();
    sinks.refuse_if_held().unwrap();
    let other = rusqlite::Connection::open(&outbox).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = std::time::Instant::now();
    assert!(is_lock_busy(&*sinks.refuse_if_held().unwrap_err()));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    other.execute_batch("ROLLBACK").unwrap();
    sinks.refuse_if_held().unwrap();
    assert_eq!(files(), before);
}
