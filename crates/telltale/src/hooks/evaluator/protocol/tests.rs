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

fn ask(stream: &mut ClosedAfter) -> ClientOutcome {
    exchange(
        stream,
        Harness::ClaudeCode,
        "fp",
        b"{}",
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
