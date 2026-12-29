//! How much one dispatch sends, and in which order.

use super::*;
use crate::sink::DeliveryBudget;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

const SECOND: Duration = Duration::from_secs(1);

fn scan_budget() -> DeliveryBudget {
    DeliveryBudget::new(10 * SECOND, usize::MAX)
}

/// An outbox in which `count` events wait for each sink, and the sinks.
fn waiting(
    directory: &Path,
    count: usize,
    sinks: Vec<Box<dyn EventSink + Send + Sync>>,
) -> (SinkSet, Vec<Event>, std::path::PathBuf) {
    let path = directory.join("private/outbox.sqlite");
    let events = (0..count).map(|_| make_health_event()).collect::<Vec<_>>();
    let names = sinks.iter().map(|sink| sink.name().to_owned());
    let names = names.collect::<Vec<_>>();
    let ids = names.iter().map(String::as_str).collect::<Vec<_>>();
    seed_pending(&path, &events.iter().collect::<Vec<_>>(), &ids).expect("events");
    let mut set = SinkSet::new();
    for sink in sinks {
        set.add_best_effort_with_retry("synthetic", sink, retry_config(3, 10));
    }
    set.enable_persistent_replay_with_capacity(path.clone(), names, CapacityLimits::default());
    (set, events, path)
}

#[test]
fn a_scan_sends_what_its_budget_allows_and_no_more() {
    let directory = tempdir().expect("directory");
    let (sink, calls) = ScriptedDurableSink::new("remote", []);
    let (sinks, ..) = waiting(directory.path(), 60, vec![Box::new(sink)]);
    let sent = || calls.lock().expect("calls").len();
    // Each row takes a second, and the time of all dispatches of a scan counts.
    let budget = scan_budget();
    let clock = FakeClock::with_dispatch_step(1_000, 500);
    sinks.dispatch_within(&clock, &budget).expect("dispatch");
    assert_eq!(sent(), 9, "the tenth would begin at the deadline");
    sinks.dispatch_within(&clock, &budget).expect("dispatch");
    assert_eq!(sent(), 9, "nothing is begun once it is spent");
    let clock = FakeClock::new(1_000);
    let next = scan_budget();
    sinks.dispatch_within(&clock, &next).expect("dispatch");
    assert_eq!(sent(), 60);
}

/// Also the first one of a sink. Each look at the clock takes a second here, there is one
/// before a row is chosen and one before it is sent, and the sinks begin in turn.
#[test]
fn no_request_begins_after_the_deadline_and_no_sink_is_always_last() {
    for (seconds, turns) in [
        (0, [[0, 0, 0]; 3]),
        (2, [[0, 0, 0]; 3]),
        // Enough for one.
        (3, [[1, 0, 0], [1, 1, 0], [1, 1, 1]]),
    ] {
        for rows in [16, usize::MAX] {
            let directory = tempdir().expect("directory");
            let (sinks, calls): (Vec<_>, Vec<_>) = ["a", "b", "c"]
                .map(|name| ScriptedDurableSink::new(name, []))
                .into_iter()
                .unzip();
            let sinks = sinks.into_iter().map(|sink| Box::new(sink) as _);
            let (sinks, ..) = waiting(directory.path(), 5, sinks.collect());
            let clock = FakeClock::with_dispatch_step(1_000, 1_000);
            for sent in turns {
                let budget = DeliveryBudget::new(seconds * SECOND, rows);
                sinks.dispatch_within(&clock, &budget).expect("dispatch");
                let calls = calls.iter().map(|calls| calls.lock().unwrap().len());
                assert_eq!(calls.collect::<Vec<_>>(), sent, "{seconds} s, {rows} rows");
            }
        }
    }
}

/// What sends a row can begin long after the row was chosen, on a machine that is busy.
/// The row is then as if it had not been chosen.
#[test]
fn a_request_that_would_begin_too_late_uses_no_attempt() {
    for (late, sent) in [(9, 1), (10, 0), (60, 0)] {
        let directory = tempdir().expect("directory");
        let (sink, calls) = ScriptedDurableSink::new("remote", []);
        let (sinks, events, path) = waiting(directory.path(), 1, vec![Box::new(sink)]);
        let clock = FakeClock {
            late: late * SECOND,
            ..FakeClock::new(1_000)
        };
        let failures = sinks.dispatch_within(&clock, &scan_budget());
        assert!(failures.expect("dispatch").is_empty());
        assert_eq!(calls.lock().expect("calls").len(), sent, "{late}");
        let outbox = Outbox::open(&path).expect("outbox");
        let row = outbox.get_delivery(&events[0].event_id, "remote");
        let row = row.expect("lookup").expect("row");
        assert_eq!(usize::try_from(row.attempts), Ok(sent));
        assert_eq!(row.state == DeliveryState::Pending, sent == 0);
        assert_eq!(row.next_attempt_at, None);
    }
}

/// Only a full queue is a reason to send before the log is written.
#[test]
fn an_event_that_is_refused_for_something_else_starts_no_delivery() {
    let directory = tempdir().expect("directory");
    let (sink, calls) = ScriptedDurableSink::new("remote", []);
    let (mut sinks, events, _) = waiting(directory.path(), 3, vec![Box::new(sink)]);
    let log = directory.path().join("events.jsonl");
    sinks.add_canonical_first_write_path_with_rotation_and_keep(
        "jsonl",
        Box::new(LocalJsonlSink::with_rotation(
            &log,
            RotationConfig::disabled(),
        )),
        &log,
        None,
        None,
    );
    let mut other = make_health_event();
    other.event_id.clone_from(&events[0].event_id);
    other.rule_count = Some(7);
    let error = sinks.persist_within(&[other], &scan_budget()).unwrap_err();
    assert!(
        error.to_string().contains("different canonical payload"),
        "{error}"
    );
    assert!(calls.lock().expect("calls").is_empty());
    assert!(!log.exists());
}

/// Answers only once it was told to.
struct WaitingSink {
    name: &'static str,
    wait: Mutex<Receiver<()>>,
    done: Option<Mutex<Sender<()>>>,
    waited: AtomicBool,
}

impl EventSink for WaitingSink {
    fn name(&self) -> &str {
        self.name
    }

    fn emit(&self, _events: &[Event]) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    fn emit_canonical_once(&self, _payload: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        let told = |wait: &Mutex<Receiver<()>>| wait.lock().unwrap().recv_timeout(20 * SECOND);
        match &self.done {
            // The fast one: tells that it has a row.
            Some(done) => done.lock().unwrap().send(())?,
            // The slow one: waits until the other has sent all of its rows.
            None if !self.waited.swap(true, Ordering::SeqCst) => {
                (0..5).try_for_each(|_| told(&self.wait))?;
            }
            None => {}
        }
        Ok(())
    }
}

#[test]
fn a_slow_sink_takes_no_time_from_the_others() {
    let directory = tempdir().expect("directory");
    let (done, wait) = channel();
    let slow = WaitingSink {
        name: "slow",
        wait: Mutex::new(wait),
        done: None,
        waited: AtomicBool::new(false),
    };
    let fast = WaitingSink {
        name: "fast",
        wait: Mutex::new(channel().1),
        done: Some(Mutex::new(done)),
        waited: AtomicBool::new(false),
    };
    let sinks: Vec<Box<dyn EventSink + Send + Sync>> = vec![Box::new(slow), Box::new(fast)];
    let (sinks, events, path) = waiting(directory.path(), 5, sinks);
    let budget = DeliveryBudget::new(20 * SECOND, 5);
    let failures = sinks.dispatch_within(&FakeClock::new(1_000), &budget);
    // The slow one has its first row back only after all rows of the fast one.
    assert!(failures.expect("dispatch").is_empty());
    let outbox = Outbox::open(&path).expect("outbox");
    let state = |event: &Event, sink| {
        let row = outbox.get_delivery(&event.event_id, sink);
        row.expect("lookup").expect("row").state
    };
    for event in &events {
        for sink in ["slow", "fast"] {
            assert_eq!(state(event, sink), DeliveryState::Acked);
        }
    }
}

/// Each row would meet the same, and has only so many attempts.
#[test]
fn an_outage_uses_up_the_attempts_of_one_row() {
    for (class, sent) in [
        (DeliveryErrorClass::TransportNoResponse, 1),
        (DeliveryErrorClass::HttpStatus { status: 429 }, 1),
        (DeliveryErrorClass::HttpStatus { status: 503 }, 1),
        (DeliveryErrorClass::HttpStatus { status: 401 }, 1),
        (DeliveryErrorClass::SinkResponseBlocked, 1),
        // What this event holds is no reason to keep the next ones back.
        (DeliveryErrorClass::HttpStatus { status: 413 }, 3),
        (DeliveryErrorClass::SinkApplicationRejected, 3),
    ] {
        let directory = tempdir().expect("directory");
        let outcomes = [ScriptedOutcome::Failure(class); 3];
        let (sink, calls) = ScriptedDurableSink::new("remote", outcomes);
        let (sinks, events, path) = waiting(directory.path(), 3, vec![Box::new(sink)]);
        let clock = FakeClock::new(1_000);
        let failures = sinks.dispatch_within(&clock, &scan_budget());
        assert_eq!(failures.expect("dispatch").len(), sent, "{class:?}");
        assert_eq!(calls.lock().expect("calls").len(), sent, "{class:?}");
        let outbox = Outbox::open(&path).expect("outbox");
        let last = outbox.get_delivery(&events[2].event_id, "remote");
        let tried = u32::from(sent == 3);
        assert_eq!(last.expect("lookup").expect("row").attempts, tried);
    }
}

/// Takes some time to refuse an event for now, on a clock of its own.
struct BusySink {
    clock: Arc<FakeClock>,
    takes: i64,
    asks: Option<Duration>,
}

impl EventSink for BusySink {
    fn name(&self) -> &str {
        "remote"
    }

    fn emit(&self, _events: &[Event]) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    fn emit_canonical_once(&self, _payload: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        self.clock.advance(self.takes);
        let class = DeliveryErrorClass::HttpStatus { status: 429 };
        let mut error = DeliveryError::new(class, 1, "busy");
        error.retry_after = self.asks;
        Err(error.into())
    }
}

/// A dispatch can take seconds, and a wait that is over when it begins is none. The
/// receiver can ask for a longer one, but not for days.
#[test]
fn the_wait_for_a_retry_begins_with_the_answer() {
    for (asks, wait) in [
        (None, 10),
        (Some(Duration::ZERO), 10),
        (Some(120 * SECOND), 120_000),
        (Some(Duration::MAX), 3_600_000),
    ] {
        let directory = tempdir().expect("directory");
        let clock = Arc::new(FakeClock::new(1_000));
        let sink = BusySink {
            clock: Arc::clone(&clock),
            takes: 4_000,
            asks,
        };
        let (sinks, events, path) = waiting(directory.path(), 1, vec![Box::new(sink)]);
        sinks
            .dispatch_within(&*clock, &scan_budget())
            .expect("dispatch");
        let outbox = Outbox::open(&path).expect("outbox");
        let row = outbox.get_delivery(&events[0].event_id, "remote");
        let row = row.expect("lookup").expect("row");
        assert_eq!(row.next_attempt_at, Some(5_000 + wait), "{asks:?}");
    }
}

/// A retry that is due comes before what was found later, or steady input would keep
/// it back for ever.
#[test]
fn events_are_handed_out_in_the_order_they_came() {
    let directory = tempdir().expect("directory");
    let (_, events, path) = waiting(
        directory.path(),
        12,
        vec![Box::new(ScriptedDurableSink::new("remote", []).0)],
    );
    let mut outbox = Outbox::open(path).expect("outbox");
    let mut record = |event_id: &str, state, next_attempt_at| {
        let update = DeliveryUpdate {
            state,
            attempts: 1,
            next_attempt_at,
            last_error_class: None,
            updated_at: 1,
        };
        outbox
            .record_delivery_at(event_id, "remote", update)
            .expect("record");
        outbox.next_ready_delivery("remote", 1_000).expect("select")
    };
    let mut order = Vec::new();
    let mut next = record(&events[0].event_id, DeliveryState::Pending, Some(1_000));
    while let Some(ready) = next {
        next = record(&ready.row.event_id, DeliveryState::Acked, None);
        order.push(ready.row.event_id);
    }
    let came = events.iter().map(|event| event.event_id.clone());
    assert_eq!(order, came.collect::<Vec<_>>());
}
