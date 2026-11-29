use super::*;
use crate::hooks::evaluator::protocol::{read_frame_by, write_frame_by};

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> std::io::Result<()> {
    write_frame_by(stream, bytes, Instant::now() + Duration::from_secs(5))
}

#[test]
fn frames_have_a_total_read_deadline() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    client.write_all(&100u32.to_be_bytes()).unwrap();
    client.write_all(b"partial").unwrap();
    let started = Instant::now();
    let result = read_frame_by(&mut server, Instant::now() + Duration::from_millis(300));
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// The macOS failure mode: the peer wrote its whole reply and closed
/// before the reader re-armed its timeout for the next chunk.
#[test]
fn a_reply_from_a_peer_that_already_closed_is_still_read() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    write_frame(&mut server, b"{\"v\":2,\"status\":\"ok\"}").unwrap();
    drop(server);
    let frame = read_frame_by(&mut client, Instant::now() + Duration::from_secs(5)).unwrap();
    assert_eq!(frame, b"{\"v\":2,\"status\":\"ok\"}");
}

#[test]
fn only_macos_einval_is_tolerated_when_arming_a_timeout() {
    let einval = std::io::Error::from_raw_os_error(libc::EINVAL);
    assert_eq!(
        peer_closed_timeout_error(&einval),
        cfg!(target_os = "macos")
    );
    // std's own zero-timeout rejection carries no OS error.
    let (stream, _peer) = UnixStream::pair().unwrap();
    let zero = stream.set_read_timeout(Some(Duration::ZERO)).unwrap_err();
    assert_eq!(zero.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!peer_closed_timeout_error(&zero));
    let other = std::io::Error::from_raw_os_error(libc::EBADF);
    assert!(!peer_closed_timeout_error(&other));
}

#[test]
fn pair_peers_report_this_uid() {
    let (a, _b) = UnixStream::pair().unwrap();
    assert_eq!(peer_uid(&a), Some(crate::hooks::config::current_uid()));
}

/// The client's reading of each refusal: nothing recorded, so evaluate
/// in-process; and an evaluator that read the request and hung up may have
/// recorded it.
#[test]
fn each_reply_status_maps_to_what_the_client_does() {
    for (status, outcome) in [
        ("busy", ClientOutcome::NotDelivered("evaluator_busy")),
        ("expired", ClientOutcome::NotDelivered("evaluator_expired")),
        (
            "fingerprint_mismatch",
            ClientOutcome::NotDelivered("evaluator_config_mismatch"),
        ),
        (
            "bad_request",
            ClientOutcome::NotDelivered("evaluator_bad_request"),
        ),
        (
            "surprise",
            ClientOutcome::DeliveredNoAnswer("evaluator_protocol_error"),
        ),
    ] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let reply = format!("{{\"v\":2,\"status\":\"{status}\"}}");
        write_frame(&mut server, reply.as_bytes()).unwrap();
        let got = exchange(
            &mut client,
            Harness::ClaudeCode,
            "fp",
            b"{}",
            Duration::from_secs(1),
        );
        assert_eq!(got, outcome, "{status}");
    }
    // Takes the request, then ends the stream without a reply.
    let (mut client, server) = UnixStream::pair().unwrap();
    server.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(
        exchange(
            &mut client,
            Harness::ClaudeCode,
            "fp",
            b"{}",
            Duration::from_secs(1)
        ),
        ClientOutcome::DeliveredNoAnswer("evaluator_no_answer")
    );
}
