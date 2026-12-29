use std::io::Write;
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use super::{
    BulkItemFailures, DEFAULT_ELASTIC_MAX_BATCH_BYTES, ElasticBulkSink, FailedBulkItem,
    bulk_item_failures, elastic_bulk_action_json,
};
use crate::sink::emit_events;
use crate::sink::http::{RetryConfig, TlsOptions};
use crate::sink::test_support::{make_health_event, read_mock_request};
use crate::sink::{DeliveryError, DeliveryErrorClass};

/// Mock Elasticsearch answering one connection per `(status, body)` pair in
/// order, then closing its listener. Returns each captured request body; it
/// stops early if no request arrives within 30 seconds, so a sink that sends
/// fewer requests fails the request-count assertion instead of hanging.
fn start_mock_elastic_sequence(
    responses: Vec<(u16, String)>,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = thread::spawn(move || {
        let mut bodies = Vec::new();
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        for (status, body) in responses {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break Some(stream),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            break None;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            };
            let Some(mut stream) = stream else {
                break;
            };
            let request = String::from_utf8_lossy(&read_mock_request(&mut stream)).to_string();
            bodies.push(request.split_once("\r\n\r\n").expect("body").1.to_string());
            let response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).expect("respond");
        }
        bodies
    });
    (format!("http://{addr}"), handle)
}

fn sink_with_attempts(endpoint: &str, max_attempts: u32) -> ElasticBulkSink {
    ElasticBulkSink::new(endpoint, "telltale-events")
        .with_transport_warning(
            Duration::from_secs(5),
            RetryConfig {
                max_attempts,
                base_delay_ms: 1,
            },
            &TlsOptions::default(),
            DEFAULT_ELASTIC_MAX_BATCH_BYTES,
            false,
        )
        .expect("sink")
}

/// A 200 bulk response with one `index` item per `(id, status)`.
fn bulk_response(items: &[(&str, u16)]) -> (u16, String) {
    let errors = items.iter().any(|(_, status)| *status >= 300);
    let items = items
        .iter()
        .map(|(id, status)| {
            if *status >= 300 {
                serde_json::json!({"index": {"_id": id, "status": status,
                    "error": {"type": "es_rejected_execution_exception", "reason": "credential-marker"}}})
            } else {
                serde_json::json!({"index": {"_id": id, "status": status, "result": "created"}})
            }
        })
        .collect::<Vec<_>>();
    (
        200,
        serde_json::json!({"took": 1, "errors": errors, "items": items}).to_string(),
    )
}

/// The `_id`s of the action lines in a captured bulk request body.
fn bulk_ids(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["index"]["_id"].as_str().map(str::to_string))
        .collect()
}

fn delivery_error<'a>(err: &'a (dyn std::error::Error + 'static)) -> &'a DeliveryError {
    err.downcast_ref::<DeliveryError>()
        .expect("structured delivery error")
}

#[test]
fn retryable_item_failures_resend_only_those_items() {
    let events = [
        make_health_event(),
        make_health_event(),
        make_health_event(),
    ];
    let ids: Vec<&str> = events.iter().map(|e| e.event_id.as_str()).collect();
    let (endpoint, handle) = start_mock_elastic_sequence(vec![
        bulk_response(&[(ids[0], 201), (ids[1], 429), (ids[2], 503)]),
        bulk_response(&[(ids[1], 201), (ids[2], 201)]),
    ]);

    emit_events(&sink_with_attempts(&endpoint, 3), &events).expect("item retry succeeds");

    let bodies = handle.join().expect("mock join");
    assert_eq!(bodies.len(), 2);
    assert_eq!(bulk_ids(&bodies[0]), [ids[0], ids[1], ids[2]]);
    assert_eq!(bulk_ids(&bodies[1]), [ids[1], ids[2]]);
}

#[test]
fn persistent_item_429_exhausts_max_attempts_as_retryable() {
    let event = make_health_event();
    let failing = bulk_response(&[(&event.event_id, 429)]);
    let (endpoint, handle) = start_mock_elastic_sequence(vec![failing.clone(); 3]);

    let err = emit_events(&sink_with_attempts(&endpoint, 3), &[event]).expect_err("exhausted");

    assert_eq!(handle.join().expect("mock join").len(), 3);
    let delivery = delivery_error(err.as_ref());
    assert_eq!(
        delivery.class,
        DeliveryErrorClass::HttpStatus { status: 429 }
    );
    assert!(delivery.class.is_retryable());
    assert_eq!(delivery.attempts, 3);
    let message = err.to_string();
    assert!(
        message.contains("1 failed item(s); status codes: 429 (after 3 attempts)"),
        "message: {message}"
    );
    assert!(!message.contains("credential-marker"), "message: {message}");
}

#[test]
fn permanent_item_failure_rejects_after_retryable_items_are_retried() {
    let events = [make_health_event(), make_health_event()];
    let ids: Vec<&str> = events.iter().map(|e| e.event_id.as_str()).collect();
    let (endpoint, handle) = start_mock_elastic_sequence(vec![
        bulk_response(&[(ids[0], 400), (ids[1], 429)]),
        bulk_response(&[(ids[1], 429)]),
    ]);

    let err = emit_events(&sink_with_attempts(&endpoint, 2), &events).expect_err("rejected");

    let bodies = handle.join().expect("mock join");
    assert_eq!(bodies.len(), 2);
    assert_eq!(bulk_ids(&bodies[1]), [ids[1]]);
    let delivery = delivery_error(err.as_ref());
    assert_eq!(delivery.class, DeliveryErrorClass::SinkApplicationRejected);
    assert_eq!(delivery.attempts, 2);
    let message = err.to_string();
    assert!(
        message.contains("2 failed item(s); status codes: 400, 429"),
        "message: {message}"
    );
}

#[test]
fn single_attempt_budget_does_not_resend_items() {
    let event = make_health_event();
    let (endpoint, handle) =
        start_mock_elastic_sequence(vec![bulk_response(&[(&event.event_id, 429)])]);

    let err = emit_events(&sink_with_attempts(&endpoint, 1), &[event]).expect_err("no resend");

    assert_eq!(handle.join().expect("mock join").len(), 1);
    let delivery = delivery_error(err.as_ref());
    assert_eq!(
        delivery.class,
        DeliveryErrorClass::HttpStatus { status: 429 }
    );
    assert_eq!(delivery.attempts, 1);
}

#[test]
fn transport_and_item_retries_share_one_attempt_budget() {
    let event = make_health_event();
    let item_429 = bulk_response(&[(&event.event_id, 429)]);
    // One transport-level 429 followed by item-level 429s: three requests in
    // total, not three per kind of retry. The mock then closes, so a fourth
    // request would be refused and surface as a transport failure.
    let (endpoint, handle) = start_mock_elastic_sequence(vec![
        (429, r#"{"error":"too many requests"}"#.to_string()),
        item_429.clone(),
        item_429,
    ]);

    let err = emit_events(&sink_with_attempts(&endpoint, 3), &[event]).expect_err("exhausted");

    assert_eq!(handle.join().expect("mock join").len(), 3);
    let delivery = delivery_error(err.as_ref());
    assert_eq!(
        delivery.class,
        DeliveryErrorClass::HttpStatus { status: 429 }
    );
    assert_eq!(delivery.attempts, 3);
}

/// Three events, each sent in a batch of its own.
fn emit_three_batches(endpoint: &str) -> (Vec<String>, Box<dyn std::error::Error>) {
    let mut sink = sink_with_attempts(endpoint, 1);
    sink.max_batch_bytes = 1;
    let events = [(); 3].map(|()| make_health_event());
    let ids = events.iter().map(|event| event.event_id.clone()).collect();
    (ids, emit_events(&sink, &events).unwrap_err())
}

#[test]
fn a_rejected_batch_does_not_keep_later_batches_from_the_receiver() {
    for (rejection, class) in [
        (
            bulk_response(&[("one", 400)]),
            DeliveryErrorClass::SinkApplicationRejected,
        ),
        (
            (413, String::new()),
            DeliveryErrorClass::HttpStatus { status: 413 },
        ),
    ] {
        let accepted = bulk_response(&[("other", 201)]);
        // The second rejection is not the one that is told.
        let last = bulk_response(&[("three", 422)]);
        let (endpoint, server) = start_mock_elastic_sequence(vec![rejection, accepted, last]);
        let (ids, error) = emit_three_batches(&endpoint);
        let sent = server.join().unwrap();
        assert_eq!(
            sent.iter()
                .flat_map(|body| bulk_ids(body))
                .collect::<Vec<_>>(),
            ids
        );
        assert_eq!(delivery_error(&*error).class, class);
        assert!(!error.to_string().contains("422"), "{error}");
    }
}

/// The receiver is gone after its one answer, so a further request would fail in
/// another way.
#[test]
fn any_other_failure_of_a_batch_ends_the_delivery() {
    let rejected = DeliveryErrorClass::SinkApplicationRejected;
    for (answer, class) in [
        (
            (401, String::new()),
            DeliveryErrorClass::AuthenticationBlocked { status: 401 },
        ),
        (
            (503, String::new()),
            DeliveryErrorClass::HttpStatus { status: 503 },
        ),
        (
            (404, String::new()),
            DeliveryErrorClass::HttpStatus { status: 404 },
        ),
        (bulk_response(&[("one", 403)]), rejected),
        (bulk_response(&[("one", 400), ("two", 403)]), rejected),
        ((200, "<html>".to_string()), rejected),
        ((200, r#"{"errors":true}"#.to_string()), rejected),
    ] {
        let (endpoint, server) = start_mock_elastic_sequence(vec![answer.clone()]);
        let (_, error) = emit_three_batches(&endpoint);
        assert_eq!(server.join().unwrap().len(), 1);
        assert_eq!(delivery_error(&*error).class, class, "{answer:?}");
    }
}

/// The receiver was reached and took the rest, so the next batch is no lost cause.
/// One that takes nothing is not pressed further.
#[test]
fn an_item_refused_for_now_does_not_keep_later_batches_from_the_receiver() {
    let events = [(); 6].map(|()| make_health_event());
    let ids = events.each_ref().map(|event| event.event_id.as_str());
    let two = |first: (usize, u16), second: (usize, u16)| {
        bulk_response(&[(ids[first.0], first.1), (ids[second.0], second.1)])
    };
    let retry = bulk_response(&[(ids[1], 429)]);
    let busy = [two((0, 201), (1, 429)), retry];
    for (answers, counts) in [
        // (of, refused, uncertain, not sent)
        (
            [
                &busy[..],
                &[two((2, 201), (3, 201)), two((4, 201), (5, 201))],
            ]
            .concat(),
            (6, 1, 0, 0),
        ),
        (
            [&busy[..], &vec![two((2, 429), (3, 429)); 2]].concat(),
            (6, 3, 0, 2),
        ),
    ] {
        let requests = answers.len();
        let (endpoint, server) = start_mock_elastic_sequence(answers);
        let mut sink = sink_with_attempts(&endpoint, 2);
        sink.max_batch_bytes = two_events_fit(&events[0]);
        let error = emit_events(&sink, &events).unwrap_err();
        let sent = server.join().unwrap();
        assert_eq!(sent.len(), requests);
        assert_eq!(bulk_ids(&sent[2]), ids[2..4]);
        let error = delivery_error(&*error);
        assert_eq!(error.class, DeliveryErrorClass::HttpStatus { status: 429 });
        assert_eq!(counted(error), counts);
    }
}

fn two_events_fit(event: &crate::event::Event) -> usize {
    let segment = super::elastic_bulk_segment(&serde_json::to_vec(event).unwrap(), "i").unwrap();
    2 * segment.0.len() + segment.0.len() / 2
}

fn counted(error: &DeliveryError) -> (usize, usize, usize, usize) {
    let counts = error.undelivered.expect("counts");
    (counts.of, counts.refused, counts.uncertain, counts.not_sent)
}

/// What the receiver may have is not counted as refused, nor what was never sent.
#[test]
fn a_failure_counts_every_event_that_was_not_delivered() {
    let accepted = bulk_response(&[("one", 201)]);
    let invalid = || (200, "<html>".to_string());
    for (answers, counts) in [
        (vec![accepted.clone(), (401, String::new())], (3, 1, 0, 1)),
        (vec![accepted.clone(), (503, String::new())], (3, 0, 1, 1)),
        (vec![accepted.clone(), invalid()], (3, 0, 1, 1)),
        // The server closes instead of an answer.
        (vec![accepted.clone()], (3, 0, 1, 1)),
        (
            vec![accepted.clone(), (200, r#"{"errors":true}"#.to_string())],
            (3, 0, 1, 1),
        ),
        (
            vec![bulk_response(&[("one", 400)]), accepted.clone(), accepted],
            (3, 1, 0, 0),
        ),
    ] {
        let (endpoint, server) = start_mock_elastic_sequence(answers.clone());
        let (_, error) = emit_three_batches(&endpoint);
        assert_eq!(server.join().unwrap().len(), answers.len());
        assert_eq!(counted(delivery_error(&*error)), counts, "{answers:?}");
    }
}

/// An attempt without a whole answer may have stored the events, whatever the next
/// one says.
#[test]
fn a_refusal_after_an_attempt_without_an_answer_is_uncertain() {
    let event = make_health_event();
    let refused = bulk_response(&[(&event.event_id, 429)]);
    let answers = vec![(504, String::new()), refused];
    let (endpoint, server) = start_mock_elastic_sequence(answers);
    let error = emit_events(&sink_with_attempts(&endpoint, 2), &[event]).unwrap_err();
    assert_eq!(server.join().unwrap().len(), 2);
    assert_eq!(counted(delivery_error(&*error)), (1, 0, 1, 0));
}

/// Only the items that were in the request without an answer are uncertain, not those
/// that were refused before.
#[test]
fn an_attempt_without_an_answer_says_nothing_of_items_refused_before() {
    let events = [(); 2].map(|()| make_health_event());
    let ids = events.each_ref().map(|event| event.event_id.as_str());
    let first = bulk_response(&[(ids[0], 400), (ids[1], 429)]);
    for (last, counts) in [
        (201, (2, 1, 0, 0)),
        (429, (2, 1, 1, 0)),
        (400, (2, 1, 1, 0)),
    ] {
        let last = bulk_response(&[(ids[1], last)]);
        let answers = vec![first.clone(), (504, String::new()), last];
        let (endpoint, server) = start_mock_elastic_sequence(answers);
        let error = emit_events(&sink_with_attempts(&endpoint, 3), &events).unwrap_err();
        assert_eq!(server.join().unwrap().len(), 3);
        assert_eq!(counted(delivery_error(&*error)), counts);
    }
}

/// The answer to a retry says nothing of the items that were not sent again.
#[test]
fn a_rejected_retry_does_not_hide_why_another_item_failed() {
    let events = [(); 3].map(|()| make_health_event());
    let ids = events.each_ref().map(|event| event.event_id.as_str());
    let most = two_events_fit(&events[0]);
    for (first, sent, class) in [
        // The credentials would fail the next batch too.
        (403, 2, DeliveryErrorClass::SinkApplicationRejected),
        (400, 3, DeliveryErrorClass::HttpStatus { status: 413 }),
    ] {
        let answers = [
            bulk_response(&[(ids[0], first), (ids[1], 429)]),
            (413, String::new()),
            bulk_response(&[(ids[2], 201)]),
        ];
        let answers = answers.into_iter().take(sent).collect();
        let (endpoint, server) = start_mock_elastic_sequence(answers);
        let mut sink = sink_with_attempts(&endpoint, 2);
        sink.max_batch_bytes = most;
        let error = emit_events(&sink, &events).unwrap_err();
        let bodies = server.join().unwrap();
        assert_eq!(bodies.len(), sent);
        assert_eq!(bulk_ids(&bodies[0]), ids[..2]);
        assert_eq!(delivery_error(&*error).class, class, "{error}");
    }
}

/// Mock Elasticsearch answering one request with the given body.
fn start_mock_elastic(response_body: impl Into<String>) -> (String, thread::JoinHandle<String>) {
    let response_body = response_body.into();
    let listener = TcpListener::bind("127.0.0.1:0").expect("mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_mock_request(&mut stream);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream.write_all(response.as_bytes()).expect("respond");
        String::from_utf8_lossy(&request).to_string()
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn emits_bulk_action_and_source_pairs_with_event_id() {
    let (endpoint, handle) = start_mock_elastic(r#"{"took":1,"errors":false,"items":[]}"#);
    let sink = ElasticBulkSink::new(&endpoint, "telltale-events").with_api_key("test-key");

    let marker = "TT_PRIVACY_ELASTIC_25";
    let mut first = make_health_event();
    first.tags.push(format!("allowlist:{marker}"));
    first.evidence.push(crate::event::Evidence {
        field: "allowlist".to_string(),
        redacted_value: marker.to_string(),
        hash: None,
        rule_id: None,
    });
    first.evidence.push(crate::event::Evidence {
        field: "url".to_string(),
        redacted_value: format!("https://example.invalid/home/{marker}/.ssh/id_rsa?mode=view"),
        hash: None,
        rule_id: None,
    });
    let events = [first, make_health_event()];
    emit_events(&sink, &events).expect("emit bulk events");

    let request = handle.join().expect("mock join");
    assert!(request.starts_with("POST /_bulk HTTP/1.1"));
    let lowercase = request.to_lowercase();
    assert!(lowercase.contains("authorization: apikey test-key"));
    assert!(lowercase.contains("content-type: application/x-ndjson"));
    assert!(!request.contains(marker));
    assert!(request.contains("https://example.invalid/[sensitive-path]?mode=view"));

    let body = request.split_once("\r\n\r\n").expect("body split").1;
    assert!(body.ends_with('\n'), "bulk body must end with a newline");
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4, "two action/source pairs");
    for pair in lines.chunks(2) {
        let action: serde_json::Value = serde_json::from_str(pair[0]).expect("action line");
        let source: serde_json::Value = serde_json::from_str(pair[1]).expect("source line");
        assert_eq!(action["index"]["_index"], "telltale-events");
        assert_eq!(action["index"]["_id"], source["event_id"]);
        assert_eq!(source["event_type"], "health");
        // Transport metadata stays out of the canonical event body.
        assert!(source.get("_index").is_none());
    }
}

#[test]
fn bulk_response_item_errors_fail_the_batch() {
    let (endpoint, handle) = start_mock_elastic(
        r#"{"took":1,"errors":true,"items":[{"index":{"_id":"a","status":403,"error":{"type":"security_exception","reason":"credential-marker=do-not-leak"}}},{"index":{"_id":"b","status":201}}]}"#,
    );
    let sink = ElasticBulkSink::new(&endpoint, "telltale-events");

    let err = emit_events(&sink, &[make_health_event()]).expect_err("item errors");
    handle.join().expect("mock join");
    let delivery = err
        .downcast_ref::<crate::sink::DeliveryError>()
        .expect("structured delivery error");
    assert_eq!(
        delivery.class,
        crate::sink::DeliveryErrorClass::SinkApplicationRejected
    );
    assert_eq!(delivery.attempts, 1);

    let message = err.to_string();
    assert!(message.contains("1 failed item(s)"), "message: {message}");
    assert!(message.contains("status codes: 403"), "message: {message}");
    assert!(!message.contains("credential-marker"), "message: {message}");
}

#[test]
fn malformed_bulk_response_fails_without_body_or_losing_attempt_count() {
    let (endpoint, handle) = start_mock_elastic("credential-marker=malformed-body");
    let sink = ElasticBulkSink::new(&endpoint, "telltale-events");

    let err = emit_events(&sink, &[make_health_event()]).expect_err("malformed response");
    handle.join().expect("mock join");
    let delivery = err
        .downcast_ref::<crate::sink::DeliveryError>()
        .expect("structured delivery error");
    assert_eq!(
        delivery.class,
        crate::sink::DeliveryErrorClass::SinkApplicationRejected
    );

    let message = err.to_string();
    assert!(
        message.contains("response is not valid JSON"),
        "message: {message}"
    );
    assert!(message.contains("after 1 attempts"), "message: {message}");
    assert!(!message.contains("credential-marker"), "message: {message}");
}

#[test]
fn basic_auth_sets_encoded_authorization_header() {
    let (endpoint, handle) = start_mock_elastic(r#"{"errors":false}"#);
    let sink =
        ElasticBulkSink::new(&endpoint, "telltale-events").with_basic_auth("telltale", "s3cret");

    emit_events(&sink, &[make_health_event()]).expect("emit");
    let request = handle.join().expect("mock join").to_lowercase();
    // base64("telltale:s3cret")
    assert!(request.contains("authorization: basic dgvsbhrhbgu6cznjcmv0"));
}

#[test]
fn bulk_item_failures_locates_failed_items_by_position() {
    assert_eq!(
        bulk_item_failures(r#"{"errors":false,"items":[]}"#),
        Ok(None)
    );
    assert_eq!(
        bulk_item_failures("not json"),
        Err("response is not valid JSON")
    );
    assert_eq!(bulk_item_failures(""), Err("response is not valid JSON"));
    assert_eq!(
        bulk_item_failures(r#"{"items":[]}"#),
        Err("response errors field is missing or not boolean")
    );
    assert_eq!(
        bulk_item_failures(r#"{"errors":"false","items":[]}"#),
        Err("response errors field is missing or not boolean")
    );

    let failures = bulk_item_failures(
        r#"{"errors":true,"items":[
                {"index":{"status":400,"error":{"reason":"credential-marker=one"}}},
                {"index":{"status":201}},
                {"index":{"status":429,"error":{"reason":"credential-marker=three"}}},
                {"index":{"error":{"reason":"credential-marker=four"}}}
            ]}"#,
    )
    .expect("valid response")
    .expect("failures");
    assert_eq!(
        failures,
        BulkItemFailures {
            items_len: 4,
            failed: vec![
                FailedBulkItem {
                    index: 0,
                    status: Some(400)
                },
                FailedBulkItem {
                    index: 2,
                    status: Some(429)
                },
                FailedBulkItem {
                    index: 3,
                    status: None
                },
            ],
        }
    );
}

#[test]
fn action_json_matches_export_format() {
    let action = elastic_bulk_action_json(
        "telltale-events",
        Some("telltale-00000000-0000-4000-8000-000000000001"),
    );
    assert_eq!(
        serde_json::to_string(&action).expect("serialize"),
        r#"{"index":{"_id":"telltale-00000000-0000-4000-8000-000000000001","_index":"telltale-events"}}"#
    );
    let without_id = elastic_bulk_action_json("telltale-events", None);
    assert_eq!(
        serde_json::to_string(&without_id).expect("serialize"),
        r#"{"index":{"_index":"telltale-events"}}"#
    );
}

mod durable;
