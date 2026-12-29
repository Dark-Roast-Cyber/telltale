//! What happens to waiting events when the names of the sinks change.

use super::super::health::DurableSinkHealth;
use super::*;

struct Lab {
    outbox: Outbox,
    path: std::path::PathBuf,
    log: std::path::PathBuf,
    events: Vec<Event>,
    _temp: tempfile::TempDir,
}

const NOW: i64 = 1_800_000_000;

fn at_most(max_pending_events: u64) -> CapacityLimits {
    CapacityLimits {
        max_pending_events,
        max_pending_bytes: u64::MAX,
    }
}

impl Lab {
    fn new() -> Self {
        let temp = tempdir().expect("tempdir");
        Self {
            outbox: Outbox::open(private_outbox_path(&temp)).expect("open outbox"),
            path: private_outbox_path(&temp),
            log: temp.path().join("events.jsonl"),
            events: Vec::new(),
            _temp: temp,
        }
    }

    /// Another event is in the log, and not read yet.
    fn write(&mut self) {
        let event = marked_event("TT_RESTING");
        append_jsonl_events(&self.log, std::slice::from_ref(&event)).expect("event");
        self.events.push(event);
    }

    /// A scan with these sinks, up to where it would send. Returns what it warns of.
    fn scan(&mut self, sinks: &[&str]) -> Vec<String> {
        crate::sink::WARNED.take();
        self.outbox
            .reconcile_jsonl(&self.log, sinks)
            .expect("reconcile");
        crate::sink::WARNED.take()
    }

    fn record(&mut self, event: usize, sink: &str, state: DeliveryState, status: u16) {
        let id = self.events[event].event_id.clone();
        let class = match state {
            DeliveryState::Acked => None,
            DeliveryState::Blocked => Some(DeliveryErrorClass::AuthenticationBlocked { status }),
            _ => Some(DeliveryErrorClass::HttpStatus { status }),
        };
        let next = (state == DeliveryState::Pending).then_some(7);
        record_delivery_for_test(&mut self.outbox, &id, sink, state, 2, next, class)
            .expect("record");
    }

    /// What this sink would be sent now.
    fn sent_to(&mut self, sink: &str) -> Vec<usize> {
        let mut sent = Vec::new();
        while let Some(ready) = self.outbox.next_ready_delivery(sink, i64::MAX / 2).unwrap() {
            let id = ready.row.event_id;
            let acked = DeliveryState::Acked;
            record_delivery_for_test(&mut self.outbox, &id, sink, acked, 1, None, None).unwrap();
            sent.push(self.events.iter().position(|e| e.event_id == id).unwrap());
        }
        sent
    }

    fn health(&self, sink: &str) -> DurableSinkHealth {
        let sinks = self.outbox.health(&[], NOW).expect("health").sinks;
        let mut sinks = sinks.into_iter();
        sinks.find(|health| health.sink_id == sink).expect("sink")
    }

    fn rows(&self, sink: &str) -> Vec<String> {
        let rows = self.events.iter().filter_map(|event| {
            let row = self.outbox.get_delivery(&event.event_id, sink);
            row.expect("read").map(|row| format!("{row:?}"))
        });
        rows.collect()
    }

    fn admits(&self, limits: CapacityLimits) -> bool {
        let next = event3_durable_batch(&[marked_event("TT_RESTING_NEXT")]).expect("batch");
        self.outbox
            .check_capacity_for_payloads(&self.log, &next.payloads, limits)
            .is_ok()
    }
}

#[test]
fn an_added_sink_gets_what_comes_and_a_removed_one_rests() {
    let mut lab = Lab::new();
    lab.write();
    lab.scan(&["a"]);
    // This one was written for `a` alone, whenever it is read.
    lab.write();
    assert!(lab.scan(&["a", "b"]).is_empty());
    assert_eq!(lab.rows("b").len(), 0);
    lab.write();
    lab.scan(&["a", "b"]);
    lab.record(0, "a", DeliveryState::Pending, 503);
    lab.record(1, "a", DeliveryState::Blocked, 401);
    let before = lab.rows("a");

    let told = lab.scan(&["b"]);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].contains("sink a is no longer configured"),
        "{told:?}"
    );
    assert!(told[0].contains("3 waiting"), "{told:?}");
    lab.write();
    assert!(lab.scan(&["b"]).is_empty(), "told once");
    let released = lab.outbox.release_blocked_for_sink("a", 1);
    assert_eq!(released.expect("release"), 0);
    assert_eq!(lab.rows("a"), before, "nothing of a row changes");
    let health = lab.health("a");
    assert_eq!((health.pending_depth, health.resting_count), (0, 3));
    assert_eq!(lab.health("b").pending_depth, 2);
    assert_eq!(lab.sent_to("b"), [2, 3]);
    assert!(lab.admits(at_most(1)), "they take no room");

    // The name is back, and what can be sent goes on by itself.
    let told = lab.scan(&["a", "b"]);
    assert!(told[0].contains("sink a is configured again"), "{told:?}");
    assert_eq!(lab.rows("a"), before);
    let health = lab.health("a");
    assert_eq!((health.pending_depth, health.blocked_count), (3, 1));
    assert_eq!(health.resting_count, 0);
    assert_eq!(lab.sent_to("a"), [0, 2]);
    let released = lab.outbox.release_blocked_for_sink("a", 1);
    assert_eq!(released.expect("release"), 1);
    assert_eq!(lab.sent_to("a"), [1]);
}

/// They were counted when they came. The receiver may still be away, and more than the
/// limits allow can wait then, but only what comes later counts.
#[test]
fn what_is_sent_again_refuses_no_scan_and_goes_out_in_order() {
    for (waits_as, returns) in [
        (DeliveryState::Pending, true),
        (DeliveryState::Blocked, true),
        (DeliveryState::Blocked, false),
        (DeliveryState::Dead, true),
        (DeliveryState::Dead, false),
    ] {
        let mut lab = Lab::new();
        for _ in 0..7 {
            lab.write();
        }
        lab.scan(&["a", "b"]);
        for event in 0..7 {
            lab.record(event, "b", DeliveryState::Acked, 0);
            match waits_as {
                DeliveryState::Blocked => lab.record(event, "a", waits_as, 401),
                DeliveryState::Dead => lab.record(event, "a", waits_as, 503),
                _ => {}
            }
        }
        let is_dead = waits_as == DeliveryState::Dead;
        assert_eq!(
            lab.admits(at_most(7)),
            is_dead,
            "each counts while it waits"
        );
        let release = |lab: &mut Lab| {
            let release = lab.outbox.release_given_up_for_sink("a", 1);
            release.expect("release").released
        };
        if returns {
            lab.scan(&["b"]);
            assert_eq!(release(&mut lab), 0, "the sink is not configured");
            lab.scan(&["a", "b"]);
        }
        let blocked = u64::from(waits_as == DeliveryState::Blocked) * 7;
        assert_eq!(
            lab.outbox.release_blocked_for_sink("a", 1).unwrap(),
            blocked
        );
        assert_eq!(release(&mut lab), u64::from(is_dead) * 7);
        assert_eq!(lab.health("a").pending_depth, 7);
        assert_eq!(lab.health("a").resting_count, 0);
        assert!(lab.admits(at_most(1)));
        let few_bytes = CapacityLimits {
            max_pending_bytes: 10_000,
            ..at_most(u64::MAX)
        };
        assert!(lab.admits(few_bytes));

        // What comes now counts, once for all of its sinks.
        lab.write();
        lab.scan(&["a", "b"]);
        assert!(!lab.admits(at_most(1)));
        assert!(lab.admits(at_most(2)));
        assert_eq!(lab.sent_to("a"), [0, 1, 2, 3, 4, 5, 6, 7]);
    }
}

/// The earlier sinks get all that was written for them, also what a repair brings to
/// light. The change waits for that.
#[test]
fn a_damaged_log_is_read_for_the_earlier_sinks_once_it_is_repaired() {
    for is_rotated in [false, true] {
        let mut lab = Lab::new();
        lab.write();
        lab.scan(&["a"]);
        let whole = fs::read(&lab.log).expect("log");
        lab.write();
        let later = fs::read(&lab.log).expect("log")[whole.len()..].to_vec();
        let damaged = if is_rotated {
            let rotated = lab.log.with_file_name("events-2099-01-01.jsonl");
            fs::rename(&lab.log, &rotated).expect("rotate");
            fs::write(&lab.log, &later).expect("active");
            rotated
        } else {
            lab.log.clone()
        };
        let end = if is_rotated { &b""[..] } else { &later };
        fs::write(&damaged, [&whole, &b"no record"[..]].concat()).expect("damage");
        for _ in 0..2 {
            assert!(lab.scan(&["b"]).is_empty(), "the change is not made yet");
            // As without a change, the damage refuses the next events.
            let is_refused = if is_rotated {
                !lab.admits(at_most(9))
            } else {
                let sink = LocalJsonlSink::with_rotation(
                    &lab.log,
                    crate::sink::jsonl::RotationConfig::disabled(),
                );
                sink.emit_canonical_jsonl_bytes(&later, false).is_err()
            };
            assert!(is_refused);
        }
        assert_eq!((lab.rows("a").len(), lab.rows("b").len()), (1, 0));
        fs::write(&damaged, [&whole, end].concat()).expect("repair");
        let told = lab.scan(&["b"]);
        assert!(told[0].contains("2 waiting event(s) rest"), "{told:?}");
        assert_eq!((lab.rows("a").len(), lab.rows("b").len()), (2, 0));
        assert!(lab.admits(at_most(1)));
    }
}

/// As after the logs were read anew, because the last one was gone.
#[test]
fn an_event_that_is_read_again_goes_to_no_sink_that_came_later() {
    let mut lab = Lab::new();
    lab.write();
    lab.scan(&["a"]);
    lab.scan(&["a", "b"]);
    fs::copy(&lab.log, lab.log.with_extension("copy")).expect("copy");
    fs::rename(lab.log.with_extension("copy"), &lab.log).expect("another file");
    let told = lab.scan(&["a", "b"]);
    assert!(told[0].contains("log last read is gone"), "{told:?}");
    assert_eq!((lab.rows("a").len(), lab.rows("b").len()), (1, 0));
}

/// A scan can change the sinks while someone asks for the status. One half of these sinks
/// is configured at any time, and each has a blocked event, which has to count once.
#[test]
fn a_change_of_the_sinks_meanwhile_does_not_show_in_the_counts() {
    let mut lab = Lab::new();
    lab.write();
    let names = |half: &str| (0..10).map(|at| format!("{half}-{at}")).collect::<Vec<_>>();
    let halves = [names("a"), names("b")];
    let all = halves.iter().flatten().map(String::as_str);
    lab.scan(&all.collect::<Vec<_>>());
    let sql = "UPDATE deliveries SET state = 'blocked', last_error_class = 'sink_response_blocked'";
    lab.outbox.connection.execute(sql, []).expect("blocked");
    lab.scan(&halves[0].iter().map(String::as_str).collect::<Vec<_>>());
    let reader = Outbox::open_read_only(&lab.path).expect("another connection");
    let outbox = &mut lab.outbox;
    let is_done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for at in 0..60 {
                let (before, after) = (&halves[at % 2], &halves[(at + 1) % 2]);
                // The one that reads can hold the lock for longer than this waits.
                while outbox.change_sinks(before, after).is_err() {}
            }
            is_done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        while !is_done.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok(health) = reader.health(&[], NOW) else {
                continue;
            };
            let count = |of: fn(&DurableSinkHealth) -> u64| health.sinks.iter().map(of).sum();
            let counts: (u64, u64) = (
                count(|sink| sink.blocked_count),
                count(|sink| sink.resting_count),
            );
            assert_eq!(counts, (10, 10));
        }
    });
}

/// The user is told for a week from when the newest of them came or was tried.
#[test]
fn resting_events_ask_for_attention_for_a_week() {
    let mut lab = Lab::new();
    lab.write();
    lab.scan(&["a"]);
    lab.scan(&["b"]);
    let day = 24 * 60 * 60;
    for (came, tried, is_told) in [
        (NOW - 6 * day, (NOW - 6 * day), true),
        (NOW - 8 * day, (NOW - 8 * day), false),
        (NOW - 9 * day, (NOW - 6 * day) * 1_000, true),
        (NOW - 9 * day, (NOW - 8 * day) * 1_000, false),
        (NOW + 9 * day, 0, true),
    ] {
        let sql = "UPDATE events SET created_at = ?1";
        lab.outbox.connection.execute(sql, [came]).expect("came");
        let sql = "UPDATE deliveries SET updated_at = ?1";
        lab.outbox.connection.execute(sql, [tried]).expect("tried");
        let health = lab.health("a");
        assert_eq!(health.resting_count, 1);
        let reasons: &[&str] = if is_told { &["delivery_resting"] } else { &[] };
        assert_eq!(health.attention_reasons, reasons, "{came} {tried}");
    }
}
