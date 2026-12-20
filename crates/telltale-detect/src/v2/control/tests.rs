use super::*;
use std::time::Duration;

#[test]
fn unset_control_never_stops() {
    let probe = ControlProbe::new(ScanControl::new());
    let mut charges = 0;
    for _ in 0..1_000 {
        assert_eq!(probe.check_charge(&mut charges), None);
    }
    assert_eq!(probe.check(), None);
    assert_eq!(charges, 0, "an unset control does no per-charge work");
}

#[test]
fn cancellation_wins_over_an_expired_deadline_and_sticks() {
    let flag = Arc::new(AtomicBool::new(true));
    let control = ScanControl::new()
        .with_deadline(Instant::now())
        .with_cancellation(Arc::clone(&flag));
    assert_eq!(control.stop_reason(), Some(ScanStop::Cancelled));
    let probe = ControlProbe::new(control);
    assert_eq!(probe.check(), Some(ScanStop::Cancelled));
    flag.store(false, Ordering::Release);
    assert_eq!(probe.check(), Some(ScanStop::Cancelled), "stops are sticky");
    assert_eq!(probe.clone().stopped(), Some(ScanStop::Cancelled));
}

#[test]
fn deadline_is_observed_within_one_stride() {
    let probe = ControlProbe::new(ScanControl::new().with_deadline(Instant::now()));
    let mut charges = 0;
    let observed = (0..DEADLINE_CHECK_STRIDE).find_map(|_| probe.check_charge(&mut charges));
    assert_eq!(observed, Some(ScanStop::DeadlineExceeded));
}

#[test]
fn future_deadline_does_not_stop() {
    let control = ScanControl::new().with_deadline(Instant::now() + Duration::from_secs(3600));
    assert_eq!(control.stop_reason(), None);
}

#[test]
fn codes_and_limits_are_closed() {
    assert_eq!(ScanStop::Cancelled.code(), "scan_cancelled");
    assert_eq!(
        ScanStop::DeadlineExceeded.to_string(),
        "scan_deadline_exceeded"
    );
    assert_eq!(
        ScanStop::Cancelled.visibility_limit().as_str(),
        "scan_cancelled"
    );
    assert_eq!(
        ScanStop::DeadlineExceeded.visibility_limit().as_str(),
        "scan_deadline_exceeded"
    );
}
