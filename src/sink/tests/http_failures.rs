//! Characterizes the Splunk HEC and Elasticsearch sinks against a scripted
//! local server: how best-effort delivery retries, classifies and reports
//! mixed transport, HTTP status and application failures, and how a durable
//! dispatch makes and classifies exactly one transport attempt.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::sink::elastic::DEFAULT_ELASTIC_MAX_BATCH_BYTES;
use crate::sink::http::{RetryConfig, TlsOptions};
use crate::sink::outbox::{CapacityLimits, DeliveryClock, DeliveryRow, DeliveryState, Outbox};
use crate::sink::splunk_hec::DEFAULT_HEC_MAX_BATCH_BYTES;
use crate::sink::test_support::{make_health_event, read_mock_request};
use crate::sink::{
    DeliveryError, DeliveryErrorClass, ElasticBulkSink, EventSink, SinkFailure, SinkSet,
    SplunkHecConfig, SplunkHecHttpSink,
};

use DeliveryErrorClass::{
    AuthenticationBlocked, HttpStatus, SinkApplicationRejected, SinkApplicationRetryable,
    SinkResponseBlocked, Timeout, TransportNoResponse,
};

/// Endpoint-controlled text that must never reach a diagnostic.
const PRIVATE: &str = "TT_PRIVATE_RESPONSE";
/// Client timeout: ample for a loopback response, and the cost of each `Hang`.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
enum Reply {
    /// This status with a body carrying `PRIVATE`.
    Status(u16),
    /// This redirect status pointing at another listener.
    Redirect(u16, String),
    /// 200 with this HEC application code.
    HecCode(i64),
    /// 200 bulk response with these item statuses, in request order.
    Items(Vec<u16>),
    /// The sink's acceptance of everything in the request.
    Accept,
    /// Read the request, then close without a response.
    Disconnect,
    /// Read the request and stay silent until the client gives up.
    Hang,
    /// Send exactly this text, then close.
    Raw(String),
    /// Send exactly this text, then stay silent until the client gives up.
    RawThenHang(String),
}

/// Answer one connection per reply, in order. Returns each request body; a
/// missing request ends the script so the caller's count assertion reports it.
fn serve(replies: Vec<Reply>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("synthetic listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    let handle = thread::spawn(move || {
        let mut bodies = Vec::new();
        let mut silent = Vec::new();
        for reply in replies {
            let Some(mut stream) = accept_within(&listener, Duration::from_secs(5)) else {
                break;
            };
            let request = String::from_utf8(read_mock_request(&mut stream)).expect("utf-8");
            let (head, body) = request.split_once("\r\n\r\n").expect("request body");
            bodies.push(body.to_string());
            let hangs = matches!(reply, Reply::RawThenHang(_));
            let (status, headers, response) = match reply {
                Reply::Disconnect => continue,
                Reply::Hang => {
                    silent.push(stream);
                    continue;
                }
                Reply::Raw(text) | Reply::RawThenHang(text) => {
                    // The client may close first when it has read enough.
                    let _ = stream.write_all(text.as_bytes());
                    if hangs {
                        silent.push(stream);
                    }
                    continue;
                }
                Reply::Status(status) => (status, String::new(), PRIVATE.to_string()),
                Reply::Redirect(status, location) => {
                    (status, format!("Location: {location}\r\n"), String::new())
                }
                Reply::HecCode(code) => (200, String::new(), hec_body(code)),
                Reply::Items(statuses) => (200, String::new(), bulk_body(body, &statuses)),
                Reply::Accept if head.starts_with("POST /_bulk ") => {
                    let statuses = vec![201; bulk_ids(body).len()];
                    (200, String::new(), bulk_body(body, &statuses))
                }
                Reply::Accept => (200, String::new(), hec_body(0)),
            };
            write!(
                stream,
                "HTTP/1.1 {status} X\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .expect("synthetic response");
        }
        for mut stream in silent {
            // Hold the connection until the client times out and closes it.
            stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let _ = stream.read(&mut [0; 16]);
        }
        bodies
    });
    (base, handle)
}

fn accept_within(listener: &TcpListener, limit: Duration) -> Option<TcpStream> {
    let deadline = Instant::now() + limit;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

fn hec_body(code: i64) -> String {
    format!(r#"{{"code":{code},"text":"{PRIVATE}"}}"#)
}

/// The `_id`s of the action lines in a bulk request body.
fn bulk_ids(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["index"]["_id"].as_str().map(str::to_string))
        .collect()
}

fn bulk_body(request: &str, statuses: &[u16]) -> String {
    let ids = bulk_ids(request);
    assert_eq!(ids.len(), statuses.len(), "one scripted status per item");
    let items = ids
        .iter()
        .zip(statuses)
        .map(|(id, &status)| {
            if status >= 300 {
                serde_json::json!({"index": {"_id": id, "status": status,
                    "error": {"type": "synthetic_exception", "reason": PRIVATE}}})
            } else {
                serde_json::json!({"index": {"_id": id, "status": status, "result": "created"}})
            }
        })
        .collect::<Vec<_>>();
    let errors = statuses.iter().any(|&status| status >= 300);
    serde_json::json!({"errors": errors, "items": items}).to_string()
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Hec,
    Elastic,
}

impl Kind {
    fn sink(self, base: &str, max_attempts: u32) -> Box<dyn EventSink + Send + Sync> {
        let retry = RetryConfig {
            max_attempts,
            base_delay_ms: 1,
        };
        let tls = TlsOptions::default();
        match self {
            Kind::Hec => Box::new(
                SplunkHecHttpSink::new(
                    format!("{base}/services/collector"),
                    "synthetic-token".into(),
                    SplunkHecConfig::default(),
                )
                .with_name("remote")
                .with_transport_warning(
                    CLIENT_TIMEOUT,
                    retry,
                    &tls,
                    DEFAULT_HEC_MAX_BATCH_BYTES,
                    false,
                )
                .expect("HEC sink"),
            ),
            Kind::Elastic => Box::new(
                ElasticBulkSink::new(base, "events")
                    .with_name("remote")
                    .with_transport_warning(
                        CLIENT_TIMEOUT,
                        retry,
                        &tls,
                        DEFAULT_ELASTIC_MAX_BATCH_BYTES,
                        false,
                    )
                    .expect("Elastic sink"),
            ),
        }
    }

    fn transport(self) -> &'static str {
        match self {
            Kind::Hec => "splunk_hec",
            Kind::Elastic => "elastic_bulk",
        }
    }

    /// The diagnostic subject of this sink's request failures.
    fn request(self) -> &'static str {
        match self {
            Kind::Hec => "Splunk HEC request",
            Kind::Elastic => "Elasticsearch bulk request",
        }
    }
}

/// `expected` is the exact text, except that `…` stands for the transport
/// library's own (non-empty) error description.
fn assert_text(text: &str, expected: &str) {
    match expected.split_once('…') {
        Some((prefix, suffix)) => assert!(
            text.len() > prefix.len() + suffix.len()
                && text.starts_with(prefix)
                && text.ends_with(suffix),
            "{text:?} does not match {expected:?}"
        ),
        None => assert_eq!(text, expected),
    }
    assert!(!text.contains(PRIVATE), "{text}");
}

type Outcome = Option<(DeliveryErrorClass, u32, String)>;

fn failed(class: DeliveryErrorClass, attempts: u32, text: impl Into<String>) -> Outcome {
    Some((class, attempts, text.into()))
}

/// Allowed attempts, the scripted replies and the expected outcome.
type Case = (u32, Vec<Reply>, Outcome);
/// A `Case` that also lists the event IDs each request must carry.
type BulkCase = (u32, Vec<Reply>, Vec<Vec<String>>, Outcome);

fn assert_outcome(kind: Kind, result: Result<(), Box<dyn std::error::Error>>, expected: &Outcome) {
    match (result, expected) {
        (Ok(()), None) => {}
        (Err(error), Some((class, attempts, text))) => {
            let delivery = error
                .downcast_ref::<DeliveryError>()
                .expect("structured delivery error");
            assert_eq!((delivery.class, delivery.attempts), (*class, *attempts));
            assert!(!format!("{error:?}").contains(PRIVATE), "{error:?}");
            assert_text(&error.to_string(), text);
        }
        (result, expected) => panic!("{kind:?}: got {result:?}, expected {expected:?}"),
    }
}

/// Emit one event with best-effort delivery; return the result and the
/// request bodies the server received.
fn emit_one(
    kind: Kind,
    max_attempts: u32,
    replies: Vec<Reply>,
) -> (Result<(), Box<dyn std::error::Error>>, Vec<String>) {
    let (base, server) = serve(replies);
    let result = kind.sink(&base, max_attempts).emit(&[make_health_event()]);
    (result, server.join().expect("synthetic server"))
}

#[test]
fn best_effort_request_retries_keep_their_classification_and_diagnostics() {
    use Reply::{Accept, Disconnect, Status};
    for kind in [Kind::Hec, Kind::Elastic] {
        let p = kind.request();
        let cases: Vec<Case> = vec![
            (3, vec![Status(429), Status(500), Accept], None),
            (
                3,
                vec![Disconnect, Status(503), Disconnect],
                failed(
                    HttpStatus { status: 503 },
                    3,
                    format!("{p} failed with HTTP 503 (after 3 attempts)"),
                ),
            ),
            (
                3,
                vec![Status(503); 3],
                failed(
                    HttpStatus { status: 503 },
                    3,
                    format!("{p} failed with HTTP 503 (after 3 attempts)"),
                ),
            ),
            (
                3,
                vec![Disconnect; 3],
                failed(
                    TransportNoResponse,
                    3,
                    format!("{p} failed: … (after 3 attempts)"),
                ),
            ),
            (
                3,
                vec![Status(503), Status(401)],
                failed(
                    AuthenticationBlocked { status: 401 },
                    2,
                    format!("{p} failed with HTTP 401 (after 2 attempts)"),
                ),
            ),
            (
                3,
                vec![Status(429), Status(403)],
                failed(
                    AuthenticationBlocked { status: 403 },
                    2,
                    format!("{p} failed with HTTP 403 (after 2 attempts)"),
                ),
            ),
            // 408 is not retried at the best-effort request layer.
            (
                3,
                vec![Status(408)],
                failed(
                    HttpStatus { status: 408 },
                    1,
                    format!("{p} failed with HTTP 408 (after 1 attempts)"),
                ),
            ),
            (
                3,
                vec![Disconnect, Status(400)],
                failed(
                    HttpStatus { status: 400 },
                    2,
                    format!("{p} failed with HTTP 400 (after 2 attempts)"),
                ),
            ),
        ];
        for (max_attempts, replies, expected) in cases {
            let count = replies.len();
            let (result, bodies) = emit_one(kind, max_attempts, replies);
            assert_eq!(bodies.len(), count, "{kind:?} {expected:?}");
            assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));
            assert_outcome(kind, result, &expected);
        }
    }
}

#[test]
fn best_effort_timeouts_are_no_response_failures() {
    use Reply::{Disconnect, Hang, Status};
    for kind in [Kind::Hec, Kind::Elastic] {
        let p = kind.request();
        let cases: Vec<Case> = vec![
            (
                2,
                vec![Disconnect, Hang],
                failed(Timeout, 2, format!("{p} failed: … (after 2 attempts)")),
            ),
            (
                3,
                vec![Status(503), Disconnect, Hang],
                failed(
                    HttpStatus { status: 503 },
                    3,
                    format!("{p} failed with HTTP 503 (after 3 attempts)"),
                ),
            ),
        ];
        for (max_attempts, replies, expected) in cases {
            let count = replies.len();
            let (result, bodies) = emit_one(kind, max_attempts, replies);
            assert_eq!(bodies.len(), count, "{kind:?} {expected:?}");
            assert_outcome(kind, result, &expected);
        }
    }
}

#[test]
fn hec_application_codes_share_the_request_retry_budget() {
    use Reply::{Disconnect, HecCode, Status};
    let cases: Vec<Case> = vec![
        (3, vec![HecCode(9), Disconnect, HecCode(0)], None),
        (
            3,
            vec![Disconnect, HecCode(9), Status(503)],
            failed(
                HttpStatus { status: 503 },
                3,
                "Splunk HEC request failed with HTTP 503 (after 3 attempts)",
            ),
        ),
        (
            3,
            vec![Status(503), HecCode(9), Disconnect],
            failed(
                SinkApplicationRetryable,
                3,
                "Splunk HEC request failed with HTTP 200: HEC code 9 (after 3 attempts)",
            ),
        ),
        (
            3,
            vec![Disconnect, HecCode(10)],
            failed(
                SinkApplicationRejected,
                2,
                "Splunk HEC request failed with HTTP 200: HEC code 10 (after 2 attempts)",
            ),
        ),
        (
            3,
            vec![HecCode(9), Status(408)],
            failed(
                HttpStatus { status: 408 },
                2,
                "Splunk HEC request failed with HTTP 408 (after 2 attempts)",
            ),
        ),
    ];
    for (max_attempts, replies, expected) in cases {
        let count = replies.len();
        let (result, bodies) = emit_one(Kind::Hec, max_attempts, replies);
        assert_eq!(bodies.len(), count, "{expected:?}");
        assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));
        assert_outcome(Kind::Hec, result, &expected);
    }
}

#[test]
fn elastic_item_resends_share_the_chunk_budget_with_request_retries() {
    use Reply::{Disconnect, Items, Status};
    let events = [make_health_event(), make_health_event()];
    let both = vec![events[0].event_id.clone(), events[1].event_id.clone()];
    let second = vec![events[1].event_id.clone()];
    let cases: Vec<BulkCase> = vec![
        // Item 408 is retryable, unlike a request-level 408.
        (
            3,
            vec![Status(503), Items(vec![201, 408]), Items(vec![201])],
            vec![both.clone(), both.clone(), second.clone()],
            None,
        ),
        (
            3,
            vec![Disconnect, Items(vec![201, 429]), Disconnect],
            vec![both.clone(), both.clone(), second.clone()],
            failed(
                TransportNoResponse,
                3,
                "Elasticsearch bulk request failed: … (after 3 attempts)",
            ),
        ),
        (
            3,
            vec![Items(vec![400, 503]), Status(503), Disconnect],
            vec![both.clone(), second.clone(), second.clone()],
            failed(
                HttpStatus { status: 503 },
                3,
                "Elasticsearch bulk request failed with HTTP 503 (after 3 attempts)",
            ),
        ),
        (
            2,
            vec![Items(vec![201, 408]), Items(vec![408])],
            vec![both.clone(), second.clone()],
            failed(
                HttpStatus { status: 408 },
                2,
                "Elasticsearch bulk response reported 1 failed item(s); status codes: 408 (after 2 attempts)",
            ),
        ),
        (
            3,
            vec![Items(vec![201, 429]), Status(401)],
            vec![both.clone(), second.clone()],
            failed(
                AuthenticationBlocked { status: 401 },
                2,
                "Elasticsearch bulk request failed with HTTP 401 (after 2 attempts)",
            ),
        ),
    ];
    for (max_attempts, replies, requests, expected) in cases {
        let (base, server) = serve(replies);
        let result = Kind::Elastic.sink(&base, max_attempts).emit(&events);
        let bodies = server.join().expect("synthetic server");
        let sent = bodies.iter().map(|body| bulk_ids(body)).collect::<Vec<_>>();
        assert_eq!(sent, requests, "{expected:?}");
        assert_outcome(Kind::Elastic, result, &expected);
    }
}

struct Clock(i64);

impl DeliveryClock for Clock {
    fn now_millis(&self) -> i64 {
        self.0
    }
}

/// One durable dispatch of one stored event whose client would allow three
/// in-process attempts. Returns the failures, the stored row and the number
/// of requests the server received.
fn dispatch_once(kind: Kind, reply: Reply) -> (Vec<SinkFailure>, DeliveryRow, usize) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("private/outbox.sqlite");
    let event = make_health_event();
    Outbox::open(&path)
        .expect("outbox")
        .insert_event(&event, &["remote"])
        .expect("insert");
    let (base, server) = serve(vec![reply]);
    let mut sinks = SinkSet::new();
    sinks.add_best_effort_with_retry(
        kind.transport(),
        kind.sink(&base, 3),
        RetryConfig {
            max_attempts: 3,
            base_delay_ms: 10,
        },
    );
    sinks.enable_persistent_replay_with_capacity(
        path.clone(),
        vec!["remote".into()],
        CapacityLimits::default(),
    );
    let failures = sinks
        .dispatch_durable_with_clock(&Clock(1000))
        .expect("dispatch");
    let requests = server.join().expect("synthetic server").len();
    let row = Outbox::open(&path)
        .expect("outbox")
        .get_delivery(&event.event_id, "remote")
        .expect("row")
        .expect("row exists");
    (failures, row, requests)
}

fn assert_durable_failure(
    kind: Kind,
    (failures, row, requests): (Vec<SinkFailure>, DeliveryRow, usize),
    state: DeliveryState,
    class: DeliveryErrorClass,
    text: &str,
) {
    assert_eq!(requests, 1, "{kind:?} {class:?}");
    assert_eq!(failures.len(), 1, "{kind:?} {class:?}");
    assert_eq!((failures[0].class, failures[0].attempts), (class, 1));
    assert_text(&failures[0].error, text);
    assert_eq!((row.state, row.attempts), (state, 1), "{kind:?} {class:?}");
    assert_eq!(row.last_error_class, Some(class));
    let next = (state == DeliveryState::Pending).then_some(1010);
    assert_eq!(row.next_attempt_at, next);
}

#[test]
fn durable_dispatch_classifies_one_attempt_and_schedules_408() {
    use DeliveryState::{Blocked, Dead, Pending};
    for kind in [Kind::Hec, Kind::Elastic] {
        let prefix = format!(
            "durable delivery attempt for sink remote: {}",
            kind.request()
        );
        let (failures, row, requests) = dispatch_once(kind, Reply::Accept);
        assert!(failures.is_empty(), "{kind:?}");
        assert_eq!(
            (row.state, row.attempts, requests),
            (DeliveryState::Acked, 1, 1)
        );

        let failure = dispatch_once(kind, Reply::Disconnect);
        let text = format!("{prefix} failed: …");
        assert_durable_failure(kind, failure, Pending, TransportNoResponse, &text);
        for (status, state, class) in [
            (408, Pending, HttpStatus { status: 408 }),
            (429, Pending, HttpStatus { status: 429 }),
            (503, Pending, HttpStatus { status: 503 }),
            (400, Dead, HttpStatus { status: 400 }),
            (401, Blocked, AuthenticationBlocked { status: 401 }),
            (403, Blocked, AuthenticationBlocked { status: 403 }),
        ] {
            let failure = dispatch_once(kind, Reply::Status(status));
            let text = format!("{prefix} failed with HTTP {status}");
            assert_durable_failure(kind, failure, state, class, &text);
        }
    }
}

#[test]
fn redirects_are_refused_and_blocked_in_both_modes() {
    for kind in [Kind::Hec, Kind::Elastic] {
        for status in [302, 307] {
            let destination = TcpListener::bind("127.0.0.1:0").expect("destination");
            destination.set_nonblocking(true).expect("nonblocking");
            let location = format!("http://{}/elsewhere", destination.local_addr().unwrap());
            let redirect = Reply::Redirect(status, location);

            let (result, bodies) = emit_one(kind, 3, vec![redirect.clone()]);
            assert_eq!(bodies.len(), 1);
            let text = format!(
                "{} failed with HTTP {status} (after 1 attempts)",
                kind.request()
            );
            assert_outcome(kind, result, &failed(SinkResponseBlocked, 1, text));

            let text = format!(
                "durable delivery attempt for sink remote: {} failed with HTTP {status}",
                kind.request()
            );
            let failure = dispatch_once(kind, redirect);
            assert_durable_failure(
                kind,
                failure,
                DeliveryState::Blocked,
                SinkResponseBlocked,
                &text,
            );
            assert_eq!(
                destination.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "{kind:?} followed a {status} redirect"
            );
        }
    }
}

/// The start of an answer whose body is not complete.
fn cut_answer(status: u16) -> String {
    format!("HTTP/1.1 {status} X\r\nContent-Length: 500\r\n\r\n{PRIVATE}")
}

/// The receiver may have stored the event, or not: as with no answer at all.
#[test]
fn a_success_that_breaks_off_is_no_answer() {
    use Reply::{Accept, Raw, RawThenHang};
    let chunk = "HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n50\r\n{\"co";
    for kind in [Kind::Hec, Kind::Elastic] {
        let prefix = format!(
            "durable delivery attempt for sink remote: {}",
            kind.request()
        );
        for (reply, class) in [
            (Raw(cut_answer(200)), TransportNoResponse),
            (Raw(cut_answer(202)), TransportNoResponse),
            (Raw(chunk.into()), TransportNoResponse),
            (RawThenHang(cut_answer(200)), Timeout),
        ] {
            let (result, bodies) = emit_one(kind, 2, vec![reply.clone(), Accept]);
            assert_eq!(bodies.len(), 2, "{kind:?}: {result:?}");
            assert_outcome(kind, result, &None);

            let failure = dispatch_once(kind, reply);
            let text = format!("{prefix} failed: …");
            assert_durable_failure(kind, failure, DeliveryState::Pending, class, &text);
        }
    }
}

/// The status has already said what became of the request.
#[test]
fn a_failure_keeps_its_status_when_its_body_breaks_off() {
    use DeliveryState::{Blocked, Dead, Pending};
    for kind in [Kind::Hec, Kind::Elastic] {
        for (status, state, class) in [
            (302, Blocked, SinkResponseBlocked),
            (400, Dead, HttpStatus { status: 400 }),
            (401, Blocked, AuthenticationBlocked { status: 401 }),
            (503, Pending, HttpStatus { status: 503 }),
        ] {
            let failure = dispatch_once(kind, Reply::Raw(cut_answer(status)));
            let text = format!(
                "durable delivery attempt for sink remote: {} failed with HTTP {status}",
                kind.request()
            );
            assert_durable_failure(kind, failure, state, class, &text);
        }
    }
}

/// These answers arrived. The receiver would give them again.
#[test]
fn a_complete_answer_that_cannot_be_read_stays_blocked() {
    let answers = [
        "Content-Length: 5\r\n\r\n{\"cod".to_string(),
        "Content-Length: 0\r\n\r\n".into(),
        "Transfer-Encoding: chunked\r\n\r\nnot a length\r\n".into(),
        format!("Connection: close\r\n\r\n{}", " ".repeat(11 << 20)),
    ];
    for kind in [Kind::Hec, Kind::Elastic] {
        for answer in &answers {
            let reply = Reply::Raw(format!("HTTP/1.1 200 X\r\n{answer}"));
            let (failures, row, requests) = dispatch_once(kind, reply);
            assert_eq!(requests, 1);
            assert_eq!(failures.len(), 1);
            assert_eq!(row.state, DeliveryState::Blocked, "{:?}", failures[0]);
            assert_eq!(row.last_error_class, Some(SinkResponseBlocked));
        }
    }
}
