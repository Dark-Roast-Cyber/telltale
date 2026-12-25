use super::*;
use crate::file_lock::LockBusy;

#[test]
fn a_long_wait_is_reported_at_intervals_and_tried_ever_less_often() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut busy = Busy::new("changes are kept", Duration::ZERO);
    assert_eq!(busy.next_wait(), None);
    let first = busy.message(at(0)).unwrap();
    assert!(first.ends_with("scanner state, log or outbox; changes are kept until it is done"));
    let waits = [(); 6].map(|()| busy.next_wait().unwrap().as_secs());
    assert_eq!(waits, [1, 2, 4, 8, 10, 10]);
    assert_eq!(busy.message(at(599)), None);
    assert!(busy.message(at(600)).unwrap().contains("for 10 minutes;"));
    assert_eq!(busy.message(at(1199)), None);
    assert!(busy.message(at(1205)).unwrap().contains("for 20 minutes;"));

    // One that ends before the quiet time is not reported.
    let mut quiet = Busy::new("delivery waits", Duration::from_secs(60));
    assert_eq!(quiet.message(at(0)), None);
    assert_eq!(quiet.message(at(59)), None);
    assert!(quiet.message(at(60)).is_some());
}

#[test]
fn only_a_busy_lock_is_waited_for() {
    let mut busy = Busy::new("changes are kept", Duration::ZERO);
    let now = Instant::now();
    assert_eq!(busy.attempt::<()>(Err(LockBusy.into()), now).unwrap(), None);
    assert!(busy.next_wait().is_some());
    assert!(busy.attempt::<()>(Err("other".into()), now).is_err());
    assert_eq!(busy.next_wait(), None);
    assert_eq!(busy.attempt(Ok(1), now).unwrap(), Some(1));
}

#[test]
fn a_lock_that_is_never_free_ends_watch_after_an_hour() {
    let start = Instant::now();
    let mut busy = Busy::new("changes are kept", Duration::ZERO);
    let mut at = |minutes: u64| {
        let now = start + Duration::from_secs(minutes * 60);
        busy.attempt::<()>(Err(LockBusy.into()), now)
    };
    assert!(
        [0, 1, 30, 59]
            .into_iter()
            .all(|minutes| at(minutes).is_ok())
    );
    let error = at(60).unwrap_err();
    assert!(error.to_string().contains("busy for an hour"), "{error}");
    // One success, and the time starts again.
    assert!(busy.attempt(Ok(()), start).is_ok());
    let later = start + Duration::from_secs(90 * 60);
    assert!(busy.attempt::<()>(Err(LockBusy.into()), later).is_ok());
}

/// A scan of several large sources can take longer than the limit. It saves the
/// state after each of them, which shows that it goes on.
#[test]
fn another_process_that_saves_the_state_is_waited_for_longer() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state.json");
    let start = Instant::now();
    let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
    let mut busy = Busy::new("changes are kept", Duration::ZERO);
    let mut refused = |minutes: u64| {
        busy.note_saved(&state, at(minutes));
        busy.attempt::<()>(Err(LockBusy.into()), at(minutes))
    };
    assert!(refused(0).is_ok());
    for (saved, age) in [(50, 300), (100, 200), (150, 100)] {
        std::fs::write(&state, "").unwrap();
        let file = std::fs::File::options().write(true).open(&state).unwrap();
        let time = SystemTime::now() - Duration::from_secs(age);
        file.set_modified(time).unwrap();
        assert!(refused(saved).is_ok(), "{saved}");
        assert!(refused(saved + 40).is_ok(), "{saved}");
    }
    assert!(refused(209).is_ok());
    assert!(refused(210).is_err());
    // The whole wait is told, not the time since the last save.
    let told = busy.ended(at(211)).unwrap();
    assert!(told.ends_with(&format!("after {} seconds", 211 * 60)));
}

/// What waits can go while the lock stays: watch then looks only at the lock, and
/// the limit still counts from the first refusal.
#[test]
fn the_end_of_a_wait_tells_how_long_it_lasted() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut busy = Busy::new("changes are kept", Duration::ZERO);
    busy.limit = Duration::from_secs(20);
    let refused = |busy: &mut Busy, now| busy.attempt::<()>(Err(LockBusy.into()), now);
    for seconds in [0, 5, 19] {
        assert!(refused(&mut busy, at(seconds)).is_ok());
    }
    assert!(refused(&mut busy, at(20)).is_err());
    let told = busy.ended(at(21)).unwrap();
    assert!(told.ends_with("free again after 21 seconds"), "{told}");
    // The next wait has its own time, and one that is over is not told again.
    assert_eq!(busy.ended(at(30)), None);
    assert!(refused(&mut busy, at(40)).is_ok());
    assert!(refused(&mut busy, at(59)).is_ok());

    // One that was not reported is not told.
    let mut quiet = Busy::new("delivery waits", Duration::from_secs(60));
    assert!(refused(&mut quiet, at(0)).is_ok());
    assert!(refused(&mut quiet, at(59)).is_ok());
    assert_eq!(quiet.ended(at(59)), None);
}
