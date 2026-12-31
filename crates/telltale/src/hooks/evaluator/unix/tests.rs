use super::*;
use crate::hooks::evaluator::protocol::{read_frame_by, write_frame_by};
use std::io::Write;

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

/// A peer that drains a little at a time lets each write make progress; the
/// write still ends at its one deadline instead of once per write.
#[test]
fn a_slowly_drained_write_ends_at_its_deadline() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let drain = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 4096];
            reader
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            while !done.load(Ordering::SeqCst) {
                let _ = reader.read(&mut chunk);
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    let bytes = vec![0_u8; 16 * 1024 * 1024];
    let started = Instant::now();
    let result = writer.write_all_by(&bytes, Instant::now() + Duration::from_millis(500));
    let elapsed = started.elapsed();
    done.store(true, Ordering::SeqCst);
    drain.join().unwrap();
    assert!(result.is_err(), "16 MiB drained in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert!(blocking(&writer), "blocking again after the failed write");
}

fn blocking(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: reads the status flags of a descriptor the stream owns.
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
    flags >= 0 && flags & libc::O_NONBLOCK == 0
}

/// A write leaves the stream as blocking as it found it, so the read of the
/// reply waits for it under its own timeout instead of failing at once.
#[test]
fn a_write_leaves_the_stream_blocking_for_the_reply() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    write_frame(&mut client, b"request").unwrap();
    assert!(blocking(&client));
    assert_eq!(
        read_frame_by(&mut server, Instant::now() + Duration::from_secs(5)).unwrap(),
        b"request"
    );
    let reply = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        write_frame(&mut server, b"reply").unwrap();
        server
    });
    let frame = read_frame_by(&mut client, Instant::now() + Duration::from_secs(5)).unwrap();
    assert_eq!(frame, b"reply");
    drop(reply.join().unwrap());
}

/// A write to an evaluator that already closed fails with an error instead
/// of raising SIGPIPE, which would end a host embedding the client that has
/// not ignored the signal. Rust ignores it at startup, so the write runs in a
/// forked child with the default action restored; the child only makes
/// system calls, never allocating, as a fork of a threaded process must.
#[test]
fn a_write_to_a_closed_peer_fails_without_sigpipe() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("evaluator.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut stream = connect_within(&socket, Duration::from_secs(5)).unwrap();
    drop(listener.accept().unwrap());
    drop(listener);
    let deadline = Instant::now() + Duration::from_secs(5);
    // SAFETY: the child calls only async-signal-safe functions before _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "{}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: restoring the default action in the child only.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        let code = match stream.write_all_by(b"request", deadline) {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => 0,
            Err(_) => 2,
            Ok(()) => 3,
        };
        // SAFETY: ends the child without running the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child forked above.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        !libc::WIFSIGNALED(status),
        "killed by signal {}",
        libc::WTERMSIG(status)
    );
    assert_eq!(libc::WEXITSTATUS(status), 0, "not a broken pipe");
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

/// Refused on accepting and closed before the request was sent: the peer
/// check and the failed write both come after the close, and the refusal is
/// still what the client reports.
#[test]
fn a_refusal_from_an_evaluator_that_closed_first_is_reported() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    write_frame(&mut server, b"{\"v\":2,\"status\":\"busy\"}").unwrap();
    drop(server);
    assert_eq!(
        exchange(
            &mut client,
            Harness::ClaudeCode,
            "fp",
            b"{}",
            Gate::Enforce,
            Duration::from_secs(1)
        ),
        ClientOutcome::NotDelivered("evaluator_busy")
    );
}

/// The client's reading of each refusal: nothing recorded, so evaluate
/// in-process; and an evaluator that read the request and hung up may have
/// recorded it.
/// `outcome` without the ID of its request, which every one of them has.
fn without_id(mut outcome: ClientOutcome) -> ClientOutcome {
    if let ClientOutcome::DeliveredNoAnswer { request_id, .. } = &mut outcome {
        assert!(!std::mem::take(request_id).is_empty());
    }
    outcome
}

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
            ClientOutcome::DeliveredNoAnswer {
                code: "evaluator_protocol_error",
                request_id: String::new(),
            },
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
            Gate::Enforce,
            Duration::from_secs(1),
        );
        assert_eq!(without_id(got), outcome, "{status}");
    }
    // Takes the request, then ends the stream without a reply.
    let (mut client, server) = UnixStream::pair().unwrap();
    server.shutdown(std::net::Shutdown::Write).unwrap();
    let got = exchange(
        &mut client,
        Harness::ClaudeCode,
        "fp",
        b"{}",
        Gate::Enforce,
        Duration::from_secs(1),
    );
    assert_eq!(
        without_id(got),
        ClientOutcome::DeliveredNoAnswer {
            code: "evaluator_no_answer",
            request_id: String::new(),
        }
    );
}
