use std::io::Write;
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use super::{
    HttpClient, HttpResponse, RetryConfig, TlsOptions, chunk_segment_ranges, join_segments,
};
use crate::sink::test_support::read_mock_request;
use crate::sink::{DeliveryError, DeliveryErrorClass};

/// Mock HTTP server answering each connection with the next status in
/// `statuses`, then exiting.
fn start_mock_server(statuses: Vec<u16>) -> (String, thread::JoinHandle<Vec<String>>) {
    start_mock_server_with_header("X-None: 1", statuses)
}

fn start_mock_server_with_header(
    header: &'static str,
    statuses: Vec<u16>,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for status in statuses {
            let (mut stream, _) = listener.accept().expect("accept");
            let request = read_mock_request(&mut stream);
            requests.push(String::from_utf8_lossy(&request).to_string());
            let response = format!(
                "HTTP/1.1 {status} X\r\n{header}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
            stream.write_all(response.as_bytes()).expect("respond");
        }
        requests
    });
    (format!("http://{addr}/ingest"), handle)
}

/// Mock HTTP server accepting each connection and closing it without a response.
fn start_closing_server(connections: usize) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = thread::spawn(move || {
        for _ in 0..connections {
            let (stream, _) = listener.accept().expect("accept");
            drop(stream);
        }
    });
    (format!("http://{addr}/ingest"), handle)
}

fn fast_retry(max_attempts: u32) -> RetryConfig {
    RetryConfig {
        max_attempts,
        base_delay_ms: 1,
    }
}

#[test]
fn endpoint_policy_is_structural_and_plaintext_consent_is_explicit() {
    for endpoint in [
        "http://127.0.0.1:9999/ingest",
        "http://[::1]/ingest",
        "https://collector.example.invalid/ingest",
    ] {
        assert!(super::validate_endpoint(endpoint, false).is_ok());
    }
    for endpoint in [
        "http://collector.example.invalid",
        "http://localhost/",
        "http://127.0.0.1.example.invalid",
        "http://127.1/",
    ] {
        assert!(super::validate_endpoint(endpoint, false).is_err());
        assert!(super::validate_endpoint(endpoint, true).is_ok());
    }
    for endpoint in [
        "https://user:synthetic@collector.example.invalid",
        "https://collector.example.invalid/#fragment",
        "file:///synthetic",
        "https:///missing",
        "not-a-url",
    ] {
        assert!(
            super::validate_endpoint(endpoint, true).is_err(),
            "{endpoint}"
        );
    }
}

#[test]
fn redirects_never_forward_authorization_or_payload() {
    for status in [301, 302, 303, 307, 308] {
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        let location = format!("http://{}/redirected", destination.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_mock_request(&mut stream);
            write!(stream, "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let client = HttpClient::new(
            Duration::from_secs(2),
            fast_retry(1),
            &TlsOptions::default(),
        )
        .unwrap();
        let response = client.post_once(
            "synthetic request",
            &url,
            &[("Authorization", "Bearer synthetic")],
            "application/json",
            b"{}",
        );
        server.join().unwrap();
        assert_eq!(
            response.unwrap_err().class,
            DeliveryErrorClass::SinkResponseBlocked
        );
        assert_eq!(
            destination.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

/// POST `{}` under one fresh retry budget; returns the result and the
/// attempts the budget used.
fn post_with_retries(
    client: &HttpClient,
    url: &str,
    headers: &[(&str, &str)],
) -> (Result<HttpResponse, DeliveryError>, u32) {
    let mut budget = client.retry_budget();
    let result = budget
        .retry(|| client.post_once("synthetic request", url, headers, "application/json", b"{}"));
    (result, budget.used())
}

#[test]
fn post_retries_5xx_until_success() {
    let (url, handle) = start_mock_server(vec![500, 500, 200]);
    let client = HttpClient::new(
        Duration::from_secs(2),
        fast_retry(3),
        &TlsOptions::default(),
    )
    .expect("client");

    let (response, attempts) = post_with_retries(&client, &url, &[("Authorization", "Bearer x")]);

    assert_eq!(response.expect("response").status, 200);
    assert_eq!(attempts, 3);
    let requests = handle.join().expect("mock join");
    assert_eq!(requests.len(), 3);
    assert!(
        requests[0]
            .to_lowercase()
            .contains("authorization: bearer x")
    );
}

#[test]
fn post_retries_429_until_success() {
    let (url, handle) = start_mock_server(vec![429, 200]);
    let client = HttpClient::new(
        Duration::from_secs(2),
        fast_retry(2),
        &TlsOptions::default(),
    )
    .expect("client");

    let (response, attempts) = post_with_retries(&client, &url, &[]);

    assert_eq!(response.expect("response").status, 200);
    assert_eq!(attempts, 2);
    assert_eq!(handle.join().expect("mock join").len(), 2);
}

/// No sooner than it asks, and not at all if a scan cannot wait for so long. A date or
/// anything else that is no number of seconds is not read.
#[test]
fn a_busy_receiver_says_when_to_come_back() {
    for (header, statuses, waited) in [
        ("Retry-After: 1", vec![429, 200], true),
        ("retry-after: 1", vec![503, 200], true),
        ("Retry-After: 0", vec![429, 200], false),
        ("Retry-After: 31", vec![429], false),
        ("Retry-After: -1", vec![429, 200], false),
        (
            "Retry-After: Wed, 21 Oct 2099 07:28:00 GMT",
            vec![429, 200],
            false,
        ),
    ] {
        let requests = statuses.len();
        let (url, handle) = start_mock_server_with_header(header, statuses);
        let client = HttpClient::new(
            Duration::from_secs(2),
            fast_retry(2),
            &TlsOptions::default(),
        );
        let began = std::time::Instant::now();
        let (response, _) = post_with_retries(&client.expect("client"), &url, &[]);
        assert_eq!(
            began.elapsed() >= Duration::from_secs(1),
            waited,
            "{header}"
        );
        assert_eq!(response.is_ok(), requests == 2, "{header}");
        assert_eq!(
            handle.join().expect("mock join").len(),
            requests,
            "{header}"
        );
    }
}

#[test]
fn post_once_does_not_retry_a_retryable_status() {
    let (url, handle) = start_mock_server(vec![503]);
    let client = HttpClient::new(
        Duration::from_secs(2),
        fast_retry(3),
        &TlsOptions::default(),
    )
    .expect("client");

    let error = client
        .post_once("synthetic request", &url, &[], "application/json", b"{}")
        .expect_err("one 503");

    assert_eq!(error.class, DeliveryErrorClass::HttpStatus { status: 503 });
    assert_eq!(error.attempts, 1);
    assert_eq!(handle.join().expect("mock join").len(), 1);
}

#[test]
fn post_returns_last_retryable_status_after_exhaustion() {
    let (url, handle) = start_mock_server(vec![503, 503]);
    let client = HttpClient::new(
        Duration::from_secs(2),
        fast_retry(2),
        &TlsOptions::default(),
    )
    .expect("client");

    let (response, _) = post_with_retries(&client, &url, &[]);

    let error = response.expect_err("exhausted");
    assert_eq!(error.class, DeliveryErrorClass::HttpStatus { status: 503 });
    assert_eq!(error.attempts, 2);
    handle.join().expect("mock join");
}

#[test]
fn post_does_not_retry_non_retryable_status() {
    let (url, handle) = start_mock_server(vec![401]);
    let client = HttpClient::new(
        Duration::from_secs(2),
        fast_retry(3),
        &TlsOptions::default(),
    )
    .expect("client");

    let (response, _) = post_with_retries(&client, &url, &[]);

    let error = response.expect_err("not retried");
    assert_eq!(
        error.class,
        DeliveryErrorClass::AuthenticationBlocked { status: 401 }
    );
    assert_eq!(error.attempts, 1);
    let requests = handle.join().expect("mock join");
    assert_eq!(requests.len(), 1);
}

#[test]
fn post_errors_with_attempt_count_when_peer_closes_without_response() {
    let (url, handle) = start_closing_server(2);
    let client = HttpClient::new(
        Duration::from_secs(1),
        fast_retry(2),
        &TlsOptions::default(),
    )
    .expect("client");

    let (response, _) = post_with_retries(&client, &url, &[]);
    let err = response.expect_err("unreachable");
    handle.join().expect("mock join");

    assert_eq!(err.attempts, 2);
    assert_eq!(err.class, DeliveryErrorClass::TransportNoResponse);
}

#[test]
fn missing_ca_file_fails_client_construction() {
    let err = HttpClient::new(
        Duration::from_secs(1),
        RetryConfig::default(),
        &TlsOptions {
            ca_file: Some("/nonexistent/ca.pem".into()),
            insecure_skip_verify: false,
            allow_insecure_http: false,
        },
    )
    .err()
    .expect("missing ca file must error");
    assert!(err.to_string().contains("ca_file"));
}

#[test]
fn chunk_ranges_cap_joined_bodies_including_trailing_newlines() {
    let segments = vec![vec![b'a'; 10], vec![b'b'; 10], vec![b'c'; 10]];
    // Two joined segments take exactly 22 bytes: the cap includes each newline.
    assert_eq!(chunk_segment_ranges(&segments, 22), [0..2, 2..3]);
    assert_eq!(chunk_segment_ranges(&segments, 21), [0..1, 1..2, 2..3]);
    let body = join_segments(&segments[0..2]);
    assert_eq!(body.len(), 22);
    assert_eq!(body, [&[b'a'; 10][..], b"\n", &[b'b'; 10], b"\n"].concat());

    // An oversized single segment is sent alone, not split, and nothing is
    // grouped with it.
    let mixed = vec![vec![b'x'; 100], vec![b'y'; 1]];
    assert_eq!(chunk_segment_ranges(&mixed, 15), [0..1, 1..2]);
    assert_eq!(join_segments(&mixed[0..1]).len(), 101);
    assert!(chunk_segment_ranges(&[], 15).is_empty());
}

#[test]
fn retryable_statuses_are_429_and_5xx() {
    let retries = |status| super::retries_request(DeliveryErrorClass::HttpStatus { status });
    assert!(retries(429));
    assert!(retries(500));
    assert!(retries(503));
    assert!(!retries(200));
    assert!(!retries(400));
    assert!(!retries(401));
    assert!(!retries(408));
}
