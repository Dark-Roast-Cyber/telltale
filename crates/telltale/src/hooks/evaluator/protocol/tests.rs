//! The client's side of an exchange, over an in-memory channel, so these run
//! on every platform with an evaluator.

use std::io::Read;

use super::*;

/// An evaluator that wrote `reply` and closed before reading anything: every
/// write fails as on a closed pipe, and `reply` is still there to read.
struct ClosedAfter(io::Cursor<Vec<u8>>);

impl ClosedAfter {
    fn replying(reply: &[u8]) -> Self {
        let mut frame = u32::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(reply);
        Self(io::Cursor::new(frame))
    }
}

impl Channel for ClosedAfter {
    fn peer_is_this_user(&mut self, _deadline: Instant) -> bool {
        true
    }

    fn read_by(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        remaining(deadline)?;
        self.0.read(buf)
    }

    fn write_all_by(&mut self, _bytes: &[u8], _deadline: Instant) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

/// An evaluator that took nothing and says nothing: writes fail, and a read
/// waits out its deadline.
struct Silent;

impl Channel for Silent {
    fn peer_is_this_user(&mut self, _deadline: Instant) -> bool {
        true
    }

    fn read_by(&mut self, _buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        std::thread::sleep(remaining(deadline)?);
        Err(timed_out())
    }

    fn write_all_by(&mut self, _bytes: &[u8], _deadline: Instant) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

fn ask(stream: &mut impl Channel) -> ClientOutcome {
    exchange(
        stream,
        Harness::ClaudeCode,
        "fp",
        b"{}",
        Gate::Enforce,
        Duration::from_secs(1),
    )
}

/// Past the connection cap, or while retiring, the evaluator answers on
/// accepting and closes, and the request can lose that race. The client still
/// reports the refusal it was given.
#[test]
fn a_refusal_sent_before_the_request_is_reported_when_the_write_fails() {
    for (status, outcome) in [
        ("busy", ClientOutcome::NotDelivered("evaluator_busy")),
        (
            "fingerprint_mismatch",
            ClientOutcome::NotDelivered("evaluator_config_mismatch"),
        ),
    ] {
        let reply = format!("{{\"v\":{PROTOCOL_VERSION},\"status\":\"{status}\"}}");
        let mut stream = ClosedAfter::replying(reply.as_bytes());
        assert_eq!(ask(&mut stream), outcome, "{status}");
    }
}

/// A request that was not sent is never answered, whatever the evaluator
/// left to read: only the two refusals it sends unread change the reason.
#[test]
fn a_failed_write_is_not_delivered_whatever_follows() {
    let replies: [&[u8]; 6] = [
        br#"{"v":2,"status":"ok","output":{"decision":"allow"}}"#,
        br#"{"v":2,"status":"expired"}"#,
        br#"{"v":2,"status":"bad_request"}"#,
        br#"{"v":1,"status":"busy"}"#,
        b"not json",
        b"",
    ];
    for reply in replies {
        let mut stream = ClosedAfter::replying(reply);
        assert_eq!(
            ask(&mut stream),
            ClientOutcome::NotDelivered("evaluator_write_failed"),
            "{}",
            String::from_utf8_lossy(reply)
        );
    }
    let mut nothing = ClosedAfter(io::Cursor::new(Vec::new()));
    assert_eq!(
        ask(&mut nothing),
        ClientOutcome::NotDelivered("evaluator_write_failed")
    );
}

/// Looking for a refusal after a failed write takes no longer than writing
/// one may, not the rest of the request's wait, which is at least
/// [`DEADLINE_MARGIN`].
#[test]
fn a_silent_evaluator_holds_a_failed_write_only_as_long_as_a_refusal_takes() {
    let start = Instant::now();
    assert_eq!(
        ask(&mut Silent),
        ClientOutcome::NotDelivered("evaluator_write_failed")
    );
    assert!(
        start.elapsed() < REFUSAL_WRITE_DEADLINE + Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}

/// Takes the request and hangs up.
struct Taken(Vec<u8>);

impl Channel for Taken {
    fn peer_is_this_user(&mut self, _deadline: Instant) -> bool {
        true
    }

    fn read_by(&mut self, _buf: &mut [u8], _deadline: Instant) -> io::Result<usize> {
        Ok(0)
    }

    fn write_all_by(&mut self, bytes: &[u8], _deadline: Instant) -> io::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// How long the evaluator may leave a call in its queue, by the request: by
/// default as long for a detect-only call as for an enforcing one, less when
/// `request_timeout_ms` is lower, and at least half a second.
#[test]
fn a_request_may_queue_for_what_its_wait_leaves_beside_the_margin() {
    let default = Duration::from_millis(crate::hooks::config::DEFAULT_REQUEST_TIMEOUT_MS);
    for (gate, configured, queue_ms) in [
        (Gate::Enforce, default, 4000),
        (Gate::DetectOnly, default, 4000),
        (Gate::DetectOnly, Duration::from_secs(3), 1000),
        (Gate::DetectOnly, Duration::ZERO, 500),
        (Gate::Enforce, Duration::ZERO, 500),
    ] {
        let mut stream = Taken(Vec::new());
        let before = now_ms();
        let timeout = configured.min(gate.evaluator_wait());
        exchange(&mut stream, Harness::ClaudeCode, "fp", b"{}", gate, timeout);
        let request: Request = serde_json::from_slice(&stream.0[4..]).unwrap();
        let latest = now_ms() + queue_ms;
        assert!(
            (before + queue_ms..=latest).contains(&request.deadline_ms),
            "{gate:?}, {configured:?}"
        );
    }
}
