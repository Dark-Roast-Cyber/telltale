//! Protocol v2 of the long-lived evaluator, shared by every transport.
//!
//! One request per connection: 4-byte big-endian length, then a JSON object;
//! the reply uses the same framing.
//!   request  {"v":2,"fingerprint":"<hex>","harness":"<registry name>",
//!             "deadline_ms":<unix ms>,"request_id":"<new for each request>",
//!             "payload":"<hook stdin>"}
//!   (`harness` selects the adapter through `crate::hooks::harness::Harness`; an
//!   unknown name is a bad_request, so the client evaluates in-process.)
//!   response {"v":2,"status":"ok","output":<stdout JSON or null>}
//!          | {"v":2,"status":"expired"|"busy"|"fingerprint_mismatch"|"bad_request"}
//!
//! Every non-"ok" status means the event was NOT recorded, so the client may
//! evaluate in-process. The daemon starts processing only before
//! `deadline_ms`, which the client sets well inside its own wait, so a client
//! that gave up never leaves behind a decision it did not return.
//!
//! A transport supplies a connected [`Channel`]: bounded reads and writes and
//! the identity of the process at the other end. Everything above that (the
//! frames, the deadlines, what each status means to the client) lives here.

use std::io;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ClientOutcome;
use crate::hooks::gate::{DETECT_ONLY_EVALUATOR_WAIT, Gate};
use crate::hooks::harness::Harness;

pub const PROTOCOL_VERSION: u32 = 2;
/// Hook payloads are bounded at 32 MiB by the client; allow framing overhead.
pub(super) const MAX_FRAME_BYTES: u32 = 33 * 1024 * 1024;
/// Total time the daemon gives a client to deliver its request.
pub(super) const SERVER_READ_DEADLINE: Duration = Duration::from_secs(5);
/// How long the daemon may take to hand a reply to its client.
pub(super) const SERVER_WRITE_DEADLINE: Duration = Duration::from_secs(10);
/// How long a refusal (`busy`, or `fingerprint_mismatch` while retiring) may
/// hold the accept loop, and so how long a client whose request could not be
/// written reads for one.
pub(super) const REFUSAL_WRITE_DEADLINE: Duration = Duration::from_millis(100);
/// Concurrent connections served; more get "busy" (the client falls back).
pub(super) const MAX_CONNECTIONS: usize = 32;
/// How long a hook waits to establish a connection (a full backlog blocks).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_millis(100);
/// Part of the client's wait reserved for evaluation after the deadline by
/// which the daemon must have started. The pieces of a call past capacity stop
/// inside it ([`crate::hooks::engine::PIECE_SCAN_LIMIT`]) and other optional scans are
/// forecast to fit, but a scan in flight cannot be stopped, so load can still take
/// an evaluation past it (docs/threat-model.md has the figures). An evaluation that
/// overruns it records nothing ([`REPLY_TIME`]) and its client evaluates in-process.
/// Telemetry then still agrees with the harness, but the time can reach the hook's
/// `timeout`, and a hook killed there leaves no record and the call runs.
pub(super) const DEADLINE_MARGIN: Duration = Duration::from_secs(6);
/// The same part of a detect-only client's wait, which is shorter in all
/// ([`DETECT_ONLY_EVALUATOR_WAIT`]). A call that starts late in its queue has
/// this long; one that starts at once has nearly the whole wait.
const DETECT_ONLY_MARGIN: Duration = Duration::from_secs(2);
/// How long the daemon waits for a session's lock while it holds the one
/// runtime. A hook running in-process holds that lock for a whole evaluation;
/// waiting that out would stall every other session.
pub(super) const SESSION_LOCK_WAIT: Duration = Duration::from_millis(500);
/// Left of the client's wait for the reply to reach it. An evaluation that ends
/// later than this records nothing.
pub(super) const REPLY_TIME: Duration = Duration::from_millis(250);
// At the least: the budget, a scan that was forecast to fit and did not, the
// lock and the reply.
const _: () = assert!(
    DEADLINE_MARGIN.as_millis()
        > 2 * crate::hooks::engine::RECOVERY_BUDGET.as_millis()
            + SESSION_LOCK_WAIT.as_millis()
            + REPLY_TIME.as_millis()
);
// A hook's default waits fit in its deadline: the wait for the evaluator, then
// the in-process fallback's wait for the session lock and its piece limit.
const _: () = assert!(
    crate::hooks::config::DEFAULT_REQUEST_TIMEOUT_MS as u128
        + crate::hooks::state::SESSION_LOCK_WAIT.as_millis()
        + crate::hooks::engine::PIECE_SCAN_LIMIT.as_millis()
        <= crate::hooks::engine::HOOK_DEADLINE.as_millis()
);

// A detect-only call may queue for as long as an enforcing one does by default,
// so parallel calls do not fall back to a build of their own more often. Its
// margin still holds the lock wait, the reply and a second to evaluate.
const _: () = assert!(
    DETECT_ONLY_EVALUATOR_WAIT.as_millis() - DETECT_ONLY_MARGIN.as_millis()
        >= crate::hooks::config::DEFAULT_REQUEST_TIMEOUT_MS as u128 - DEADLINE_MARGIN.as_millis()
        && DETECT_ONLY_MARGIN.as_millis()
            >= SESSION_LOCK_WAIT.as_millis() + REPLY_TIME.as_millis() + 1000
);

/// The margin of a wait behind `gate`. The client and the evaluator find the
/// same one: the fingerprint covers the mode.
pub(super) fn deadline_margin(gate: Gate) -> Duration {
    match gate {
        Gate::DetectOnly => DETECT_ONLY_MARGIN,
        Gate::Enforce => DEADLINE_MARGIN,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Request {
    pub v: u32,
    pub fingerprint: String,
    pub harness: String,
    pub deadline_ms: u64,
    /// Kept with the decision, so that a client that got no answer finds its own.
    /// Empty from a build that sends none.
    #[serde(default)]
    pub request_id: String,
    pub payload: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Response {
    pub v: u32,
    pub status: String,
    #[serde(default)]
    pub output: Option<Value>,
}

impl Response {
    pub(super) fn status(status: &str) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            status: status.to_owned(),
            output: None,
        }
    }
}

/// One connected end of a transport. Nothing here may block past the
/// deadline it is given.
pub(super) trait Channel {
    /// Whether the process at the other end runs as this user. A server may
    /// need the first request bytes for that (a named pipe can only be
    /// impersonated once data was read), so it may read before `deadline`;
    /// those bytes are still returned by [`Self::read_by`].
    fn peer_is_this_user(&mut self, deadline: Instant) -> bool;
    /// Read at most `buf.len()` bytes before `deadline`: `Ok(0)` at the end of
    /// the stream, an error of kind `TimedOut` once the deadline passed.
    fn read_by(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize>;
    /// Write all of `bytes` before `deadline`.
    fn write_all_by(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<()>;
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "deadline passed")
}

/// What is left until `deadline`, or a `TimedOut` error when nothing is.
pub(super) fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(timed_out)
}

/// Read exactly `buf.len()` bytes before `deadline`, however the peer paces them.
pub(super) fn read_exact_by(
    stream: &mut impl Channel,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        remaining(deadline)?;
        match stream.read_by(&mut buf[filled..], deadline) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// One frame before `deadline`. The body grows as bytes arrive, so a claimed
/// length alone never allocates the maximum.
pub(super) fn read_frame_by(stream: &mut impl Channel, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    read_exact_by(stream, &mut len, deadline)?;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::other("frame too large"));
    }
    let len = len as usize;
    let mut body = Vec::with_capacity(len.min(64 * 1024));
    let mut chunk = vec![0u8; 64 * 1024];
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        read_exact_by(stream, &mut chunk[..want], deadline)?;
        body.extend_from_slice(&chunk[..want]);
    }
    Ok(body)
}

pub(super) fn write_frame_by(
    stream: &mut impl Channel,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|len| *len <= MAX_FRAME_BYTES)
        .ok_or_else(|| io::Error::other("frame too large"))?;
    stream.write_all_by(&len.to_be_bytes(), deadline)?;
    stream.write_all_by(bytes, deadline)
}

/// Best effort: a client that went away gets nothing.
pub(super) fn reply(stream: &mut impl Channel, response: &Response, within: Duration) {
    if let Ok(bytes) = serde_json::to_vec(response) {
        let _ = write_frame_by(stream, &bytes, Instant::now() + within);
    }
}

/// Send one hook payload over a connected `stream` and read what the
/// evaluator made of it. The transport has already found the endpoint and
/// checked what it can about it before connecting.
pub(super) fn exchange(
    stream: &mut impl Channel,
    harness: Harness,
    fingerprint: &str,
    payload: &[u8],
    gate: Gate,
    timeout: Duration,
) -> ClientOutcome {
    let margin = deadline_margin(gate);
    let wait = timeout.max(margin + Duration::from_millis(500));
    // From the same moment as `deadline_ms`, however long connecting took: the
    // daemon stops recording `REPLY_TIME` before this.
    let deadline = Instant::now() + wait;
    // The endpoint checks before connecting can race; the peer's identity cannot.
    if !stream.peer_is_this_user(deadline) {
        return ClientOutcome::NotDelivered("evaluator_peer_untrusted");
    }
    let request_id = crate::hooks::telemetry::new_record_id();
    let request = Request {
        v: PROTOCOL_VERSION,
        fingerprint: fingerprint.to_owned(),
        harness: harness.name().to_owned(),
        deadline_ms: now_ms() + (wait - margin).as_millis() as u64,
        request_id: request_id.clone(),
        payload: String::from_utf8_lossy(payload).into_owned(),
    };
    let unanswered = |code| ClientOutcome::DeliveredNoAnswer { code, request_id };
    let Ok(bytes) = serde_json::to_vec(&request) else {
        return ClientOutcome::NotDelivered("evaluator_request_encoding");
    };
    if write_frame_by(stream, &bytes, deadline).is_err() {
        return refused_unread(stream, deadline)
            .unwrap_or(ClientOutcome::NotDelivered("evaluator_write_failed"));
    }
    let reply = match read_frame_by(stream, deadline) {
        Ok(reply) => reply,
        Err(_) => return unanswered("evaluator_no_answer"),
    };
    match serde_json::from_slice::<Response>(&reply) {
        Ok(response) if response.v == PROTOCOL_VERSION && response.status == "ok" => {
            ClientOutcome::Answered(response.output)
        }
        // Rejected before any processing: safe to evaluate in-process.
        Ok(response) => match response.status.as_str() {
            "fingerprint_mismatch" => ClientOutcome::NotDelivered("evaluator_config_mismatch"),
            "expired" => ClientOutcome::NotDelivered("evaluator_expired"),
            "busy" => ClientOutcome::NotDelivered("evaluator_busy"),
            "bad_request" => ClientOutcome::NotDelivered("evaluator_bad_request"),
            _ => unanswered("evaluator_protocol_error"),
        },
        Err(_) => unanswered("evaluator_protocol_error"),
    }
}

/// Why an evaluator that never read the request refused it. It sends `busy`
/// or `fingerprint_mismatch` on accepting a connection and closes without
/// reading, so a request written after that close fails while the refusal is
/// still there to read. Nothing was delivered whatever arrives: any other
/// reply, or none within the time a refusal may take, is `None`.
fn refused_unread(stream: &mut impl Channel, deadline: Instant) -> Option<ClientOutcome> {
    let by = deadline.min(Instant::now() + REFUSAL_WRITE_DEADLINE);
    let reply = read_frame_by(stream, by).ok()?;
    let response = serde_json::from_slice::<Response>(&reply).ok()?;
    if response.v != PROTOCOL_VERSION {
        return None;
    }
    match response.status.as_str() {
        "busy" => Some(ClientOutcome::NotDelivered("evaluator_busy")),
        "fingerprint_mismatch" => Some(ClientOutcome::NotDelivered("evaluator_config_mismatch")),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
