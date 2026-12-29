use super::*;

use rusqlite::{Connection, params};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

fn assert_http_header(request: &str, expected_name: &str, expected_value: &str) {
    let actual = request
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(expected_name)
                .then_some(value.trim())
        });
    assert_eq!(
        actual,
        Some(expected_value),
        "expected HTTP header {expected_name}: {expected_value}; captured request:\n{request}"
    );
}

/// Owns a loopback listener whose connections are dropped without a response, so every
/// delivery attempt fails while the port stays reserved for the guard's lifetime.
struct UnreachableHecEndpoint {
    url: String,
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl UnreachableHecEndpoint {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("unreachable listener");
        let addr = listener.local_addr().expect("unreachable listener addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let accept_thread = thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                drop(connection);
            }
        });
        Self {
            url: format!("http://{addr}/services/collector"),
            addr,
            stop,
            accept_thread: Some(accept_thread),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for UnreachableHecEndpoint {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let joined = handle.join();
            if !thread::panicking() {
                joined.expect("unreachable endpoint thread");
            }
        }
    }
}

pub(crate) fn blocked_outbox_fixture() -> (TempDir, PathBuf, String) {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let config_dir = temp.path().join("config");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs directory");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let outbox_path = temp.path().join("private-outbox").join("outbox.sqlite");
    let yaml_path = |path: &std::path::Path| {
        serde_yaml::to_string(&path.to_string_lossy().to_string())
            .expect("serialize YAML path")
            .trim()
            .to_string()
    };
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
            yaml_path(&outbox_path),
            yaml_path(&log_path)
        ),
    )
    .expect("write durable outputs config");

    let setup = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("create durable outbox fixture");
    assert!(
        setup.status.success(),
        "fixture scan failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );

    let event_id = fs::read_to_string(&log_path)
        .expect("read durable event")
        .lines()
        .next()
        .map(|line| serde_json::from_str::<Value>(line).expect("parse durable event"))
        .and_then(|event| event["event_id"].as_str().map(str::to_string))
        .expect("durable event ID");
    let connection = Connection::open(&outbox_path).expect("open fixture outbox");
    connection
        .execute(
            "INSERT INTO deliveries
             (event_id, sink_id, state, attempt_count, next_attempt_at,
              last_error_class, last_error_status, updated_at)
             VALUES (?1, 'remote', 'blocked', 7, NULL,
                     'authentication_blocked', 403, 11)",
            params![&event_id],
        )
        .expect("seed blocked delivery");
    connection
        .execute(
            "UPDATE meta SET value = '[\"remote\"]' WHERE key = 'durable_sink_ids'",
            [],
        )
        .expect("the last scan had the sink");

    (temp, outbox_path, event_id)
}

#[test]
fn status_keeps_valid_outbox_health_when_journal_is_unavailable() {
    let (temp, outbox_path, event_id) = blocked_outbox_fixture();
    let connection = Connection::open(&outbox_path).unwrap();
    connection
        .execute(
            "UPDATE meta SET value = '[\"acked-sink\",\"dead-sink\",\"pending-sink\",\"remote\"]'
             WHERE key = 'durable_sink_ids'",
            [],
        )
        .unwrap();
    for (sink, state) in [
        ("pending-sink", "pending"),
        ("dead-sink", "dead"),
        ("acked-sink", "acked"),
    ] {
        connection
            .execute(
                "INSERT INTO deliveries (event_id, sink_id, state, attempt_count, updated_at)
             VALUES (?1, ?2, ?3, 1, 12)",
                params![&event_id, sink, state],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO sink_health (sink_id) VALUES (?1)",
                params![sink],
            )
            .unwrap();
    }
    connection
        .execute(
            "INSERT INTO sink_health (sink_id, last_error_at, last_error_class, last_error_status)
         VALUES ('remote', 11, 'authentication_blocked', 403)",
            [],
        )
        .unwrap();
    drop(connection);
    let activity = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000012",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "codex",
        "content-canary",
        &[],
    )
    .to_string();
    let historical = serde_json::json!({"schema_version":"1.0", "event_id":"historical-status", "event_type":"activity", "timestamp":"2026-05-01T00:00:00Z", "severity":"informational", "risk_score":0, "client":"codex", "session_id":"content-canary"}).to_string();
    let log_path = temp.path().join("path-canary-journal.jsonl");
    let state_path = temp.path().join("absent-state/state.json");
    let before = fs::read(&outbox_path).unwrap();
    let parent_entries = fs::read_dir(outbox_path.parent().unwrap()).unwrap().count();
    for (contents, reason) in [
        (None, "no_native_health"),
        (Some(""), "no_native_health"),
        (Some("{content-canary"), "journal_read_failed"),
        (Some(activity.as_str()), "no_native_health"),
    ] {
        if let Some(contents) = contents {
            fs::write(&log_path, contents).unwrap();
        }
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["status", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .args(["--outbox-path"])
            .arg(&outbox_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(status["status"], "unavailable");
        assert_eq!(
            status["journal_status"],
            serde_json::json!({"availability":"unavailable", "reason":reason})
        );
        assert_eq!(status["last_scan_time"], Value::Null);
        assert_eq!(status["health_check_status"], Value::Null);
        assert_eq!(status["detection_count"], Value::Null);
        let health = &status["durable_queue_health"];
        assert_eq!(health["mode"], "durable");
        assert_eq!(health["sinks"]["remote"]["pending_depth"], 1);
        assert_eq!(
            health["sinks"]["remote"]["last_error"]["class"],
            "authentication_blocked"
        );
        assert_eq!(health["sinks"]["pending-sink"]["pending_depth"], 1);
        assert!(
            health["sinks"]["pending-sink"]["pending_bytes"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(health["sinks"]["dead-sink"]["dead_count"], 1);
        assert_eq!(health["sinks"]["dead-sink"]["pending_depth"], 0);
        assert_eq!(health["sinks"]["acked-sink"]["pending_depth"], 0);
        let displayed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!displayed.contains("path-canary"));
        assert!(!displayed.contains("content-canary"));
        assert!(!displayed.contains(&temp.path().to_string_lossy().to_string()));
        assert!(output.stderr.is_empty());
        assert_eq!(fs::read(&outbox_path).unwrap(), before);
        assert_eq!(
            fs::read_dir(outbox_path.parent().unwrap()).unwrap().count(),
            parent_entries
        );
        assert!(!state_path.parent().unwrap().exists());
    }
    let health = native_test_event(
        "health",
        "telltale-00000000-0000-4000-8000-000000000014",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "scanner",
        "scanner",
        &[],
    )
    .to_string();
    let obsolete_two = historical.replace("\"1.0\"", "\"2.0\"");
    for contents in [
        historical.clone(),
        obsolete_two,
        format!("{health}\n{historical}"),
        format!("{health}\n{}", historical.replace("\"1.0\"", "\"2.0\"")),
    ] {
        fs::write(&log_path, &contents).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["status", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path)
            .args(["--outbox-path"])
            .arg(&outbox_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(status["status"], "unavailable");
        assert_ne!(status["status"], "historical_only");
        assert_ne!(status["status"], "ok");
        assert_eq!(
            status["journal_status"],
            serde_json::json!({"availability":"unavailable", "reason":"journal_read_failed"})
        );
        assert_eq!(status["last_scan_time"], Value::Null);
        assert_eq!(status["health_check_status"], Value::Null);
        assert_eq!(status["detection_count"], Value::Null);
        assert_eq!(status["attention_required"], true, "one is blocked");
        let displayed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!displayed.contains("historical_only"));
        assert!(!displayed.contains("unsupported_schema_version"));
        assert!(!displayed.contains("invalid event"));
        assert!(!displayed.contains("jsonschema"));
        assert!(!displayed.contains("path-canary"));
        assert!(!displayed.contains("content-canary"));
        assert!(!displayed.contains(&temp.path().to_string_lossy().to_string()));
        assert!(output.stderr.is_empty());
        assert_eq!(fs::read(&outbox_path).unwrap(), before);
        assert_eq!(
            fs::read_dir(outbox_path.parent().unwrap()).unwrap().count(),
            parent_entries
        );
        assert!(!state_path.parent().unwrap().exists());
    }
}

#[test]
fn status_preserves_native_shape_and_unavailable_outbox_semantics() {
    let (temp, outbox_path, _) = blocked_outbox_fixture();
    let log_path = temp.path().join("status-journal.jsonl");
    let state_path = temp.path().join("absent-state/state.json");
    let health = native_test_event(
        "health",
        "telltale-00000000-0000-4000-8000-000000000014",
        "2026-05-01T00:00:00.000Z",
        "informational",
        "scanner",
        "scanner",
        &[],
    )
    .to_string();
    fs::write(&log_path, &health).unwrap();
    let run = |outbox: Option<&Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args(["status", "--log-path"])
            .arg(&log_path)
            .args(["--state-path"])
            .arg(&state_path);
        if let Some(path) = outbox {
            command.arg("--outbox-path").arg(path);
        }
        command.output().unwrap()
    };
    let mut legacy: Value = serde_json::from_slice(&run(None).stdout).unwrap();
    let output = run(Some(&outbox_path));
    assert!(output.status.success());
    let mut native: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(native["status"], "ok");
    assert!(native.get("journal_status").is_none());
    assert_eq!(native["durable_queue_health"]["mode"], "durable");
    legacy
        .as_object_mut()
        .unwrap()
        .remove("durable_queue_health");
    native
        .as_object_mut()
        .unwrap()
        .remove("durable_queue_health");
    assert_eq!(native, legacy);

    let missing = temp.path().join("absent-outbox/outbox.sqlite");
    let corrupt = temp.path().join("corrupt.sqlite");
    fs::write(&corrupt, b"synthetic-corrupt-outbox-content-canary").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&corrupt, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let connection = Connection::open(&outbox_path).unwrap();
    connection.execute_batch("BEGIN EXCLUSIVE").unwrap();
    for path in [&missing, &corrupt, &outbox_path] {
        fs::write(&log_path, &health).unwrap();
        let output = run(Some(path));
        assert!(output.status.success());
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(status["status"], "ok");
        assert_eq!(status["durable_queue_health"]["mode"], "unavailable");
        assert_eq!(
            status["durable_queue_health"]["error"]["class"],
            "durable_storage"
        );
        assert!(status.get("journal_status").is_none());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("content-canary"));
        fs::remove_file(&log_path).unwrap();
        let output = run(Some(path));
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("no_native_health"));
    }
    connection.execute_batch("ROLLBACK").unwrap();
    assert!(!missing.parent().unwrap().exists());
    assert!(!state_path.parent().unwrap().exists());
    assert_eq!(
        fs::read(&corrupt).unwrap(),
        b"synthetic-corrupt-outbox-content-canary"
    );
    let output = run(None);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

fn start_mock_hec_server() -> (
    String,
    mpsc::Receiver<String>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    start_mock_http_server(
        "/services/collector",
        1024,
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"code\":0}"
            .to_string(),
    )
}

/// Reads one request from a stream a mock server accepted: the headers and the
/// body their Content-Length announces (no body when it is missing). A read
/// error, the 2-second read timeout or an end of stream ends the request early
/// and returns the bytes read so far.
fn read_mock_request(stream: &mut TcpStream, buffer_size: usize) -> Vec<u8> {
    stream.set_nonblocking(false).expect("blocking stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    let mut request = Vec::new();
    let mut buf = vec![0_u8; buffer_size];
    while let Ok(read) = stream.read(&mut buf) {
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buf[..read]);
        if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length").then_some(value)
                })
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if request.len() - header_end - 4 >= content_length {
                break;
            }
        }
    }
    request
}

fn start_mock_http_server(
    endpoint_path: &str,
    buffer_size: usize,
    response: String,
) -> (
    String,
    mpsc::Receiver<String>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP server");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let addr = listener.local_addr().expect("listener addr");
    let (tx, rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        loop {
            match shutdown_rx.try_recv() {
                Ok(()) | Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {}
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let request = read_mock_request(&mut stream, buffer_size);
                    let _ = tx.send(String::from_utf8_lossy(&request).to_string());
                    stream
                        .write_all(response.as_bytes())
                        .expect("write mock HTTP response");
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    (
        format!("http://{addr}{endpoint_path}"),
        rx,
        shutdown_tx,
        handle,
    )
}

#[test]
fn mock_http_server_frames_bytes_and_bounds_partial_requests_and_shutdown() {
    let (endpoint, requests, shutdown, handle) = start_mock_hec_server();
    let address = endpoint
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    for termination in ["complete", "eof", "timeout"] {
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let header = b"POST /services/collector HTTP/1.1\r\nCoNtEnT-LeNgTh: 2\r\n\r\n";
        stream.write_all(header).unwrap();
        stream.write_all(&[0xc4]).unwrap();
        assert!(matches!(
            requests.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        match termination {
            "complete" => stream.write_all(&[0xb0]).unwrap(),
            "eof" => stream.shutdown(std::net::Shutdown::Write).unwrap(),
            _ => {}
        }
        let request = requests.recv_timeout(Duration::from_secs(4)).unwrap();
        let mut expected = header.to_vec();
        expected.push(0xc4);
        if termination == "complete" {
            expected.push(0xb0);
        }
        assert_eq!(request, String::from_utf8_lossy(&expected));
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("{\"code\":0}"));
    }
    shutdown.send(()).unwrap();
    assert!(matches!(
        requests.recv_timeout(Duration::from_secs(2)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    handle.join().unwrap();
}

#[test]
fn scan_once_can_emit_to_splunk_hec_without_disabling_jsonl() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();
    let (proxy_endpoint, proxy_requests, proxy_shutdown, proxy_handle) = start_mock_hec_server();

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(&root)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--splunk-hec-endpoint", &hec_endpoint])
        .args(["--splunk-hec-token", "test-token"])
        .env("ALL_PROXY", &proxy_endpoint)
        .env("HTTP_PROXY", &proxy_endpoint)
        .env("HTTPS_PROXY", &proxy_endpoint)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    proxy_shutdown.send(()).unwrap();
    proxy_handle.join().unwrap();
    assert!(
        proxy_requests.try_recv().is_err(),
        "loopback telemetry escaped via ambient proxy"
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lines = fs::read_to_string(&log_path).expect("jsonl log");
    assert_eq!(lines.lines().count(), 1);
    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("hec request");
    assert!(request.starts_with("POST /services/collector HTTP/1.1"));
    assert_http_header(&request, "Authorization", "Splunk test-token");
    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let envelope: Value = serde_json::from_str(body.trim()).expect("hec envelope");
    assert_eq!(envelope["index"], "telltale");
    assert_eq!(envelope["sourcetype"], "telltale:json");
    assert_eq!(envelope["event"]["event_type"], "health");
    assert_eq!(
        envelope["event"]["source_counts"]
            .as_object()
            .unwrap()
            .len(),
        0
    );
    assert!(envelope["event"].get("index").is_none());
}

#[test]
fn https_sink_retains_proxy_connect_without_plaintext_credentials() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let (proxy, requests, shutdown, handle) = start_mock_http_server(
        "",
        1024,
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--no-local-config",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(root)
        .arg("--log-path")
        .arg(temp.path().join("events.jsonl"))
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .args([
            "--splunk-hec-endpoint",
            "https://synthetic-collector.invalid/ingest",
            "--splunk-hec-token",
            "synthetic-transport-token",
        ])
        .env("ALL_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .unwrap();
    shutdown.send(()).unwrap();
    handle.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let request = requests
        .try_recv()
        .expect("HTTPS CONNECT reached configured proxy");
    assert!(request.starts_with("CONNECT synthetic-collector.invalid:443 HTTP/1.1"));
    assert!(!request.contains("synthetic-transport-token"));
}

#[test]
fn scan_once_emits_identical_events_to_jsonl_hec_and_elastic() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();
    let (elastic_endpoint, elastic_requests, elastic_shutdown, elastic_handle) =
        start_mock_elastic_server();
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\nsinks:\n  - name: local\n    type: jsonl\n  - name: elastic\n    type: elastic_bulk\n    endpoint: {elastic_endpoint}\n    index: telltale-events\n    api_key: {{ env: TEST_ELASTIC_API_KEY }}\n"
        ),
    )
    .expect("write outputs config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--root",
            "tests/fixtures/session_stores",
            "--log-path",
        ])
        .arg(&log_path)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--splunk-hec-endpoint", &hec_endpoint])
        .args(["--splunk-hec-token", "test-token"])
        .arg("--install-inventory-disabled")
        .env("TEST_ELASTIC_API_KEY", "elastic-test-key")
        .output()
        .expect("run telltale");

    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    elastic_shutdown.send(()).expect("stop mock elastic server");
    elastic_handle.join().expect("mock elastic thread");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let jsonl_events = fs::read_to_string(&log_path)
        .expect("jsonl log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("jsonl event"))
        .collect::<Vec<_>>();
    let hec_events = requests
        .iter()
        .flat_map(|request| {
            assert!(request.starts_with("POST /services/collector HTTP/1.1"));
            assert_http_header(&request, "Authorization", "Splunk test-token");
            // Envelopes are batched: one request body holds one envelope
            // per line.
            let body = request.split_once("\r\n\r\n").expect("body split").1;
            body.lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| {
                    let envelope: Value = serde_json::from_str(line).expect("hec envelope");
                    assert_eq!(envelope["index"], "telltale");
                    assert_eq!(envelope["sourcetype"], "telltale:json");
                    envelope["event"].clone()
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

    assert_eq!(hec_events.len(), jsonl_events.len());
    assert_eq!(hec_events, jsonl_events);

    let elastic_events = elastic_requests
        .iter()
        .flat_map(|request| {
            assert!(request.starts_with("POST /_bulk HTTP/1.1"));
            let body = request.split_once("\r\n\r\n").expect("bulk body").1;
            let lines = body
                .lines()
                .filter(|line| !line.trim().is_empty())
                .collect::<Vec<_>>();
            assert_eq!(lines.len() % 2, 0);
            lines
                .chunks(2)
                .map(|pair| serde_json::from_str::<Value>(pair[1]).expect("elastic event"))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(elastic_events.len(), jsonl_events.len());
    assert_eq!(elastic_events, jsonl_events);
    assert!(jsonl_events.iter().all(|event| {
        event.get("source_discovery").is_none() && event.get("diagnostic_warnings").is_none()
    }));

    let detections = jsonl_events
        .iter()
        .filter(|event| event["event_type"] == "detection")
        .collect::<Vec<_>>();
    assert_eq!(
        detections.len(),
        41,
        "expected canonical fixture detections"
    );
    assert!(detections.iter().any(|event| {
        event["session_id"] == "tool-injection-shape-session"
            && event["rule_ids"].as_array().is_some_and(|rule_ids| {
                rule_ids
                    .iter()
                    .any(|rule_id| rule_id == "tool.injection.shape")
            })
    }));
}

#[test]
fn scan_once_requires_splunk_hec_endpoint_and_token_together() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(&root)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args([
            "--splunk-hec-endpoint",
            "http://127.0.0.1:8088/services/collector",
        ])
        .output()
        .expect("run telltale");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(
        "--splunk-hec-endpoint and --splunk-hec-token [redacted-secret] be set together"
    ));
    assert!(!log_path.exists());
    assert!(!state_path.exists());
}

#[test]
fn scan_once_continues_and_alerts_when_splunk_hec_is_unreachable() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let unreachable = UnreachableHecEndpoint::start();

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--no-local-config", "--root"])
        .arg(&root)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--splunk-hec-endpoint", unreachable.url()])
        .args(["--splunk-hec-token", "test-token"])
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "remote sink failure must not abort the scan; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The local JSONL log has the health event plus the delivery-failure alert.
    let jsonl_events = fs::read_to_string(&log_path)
        .expect("jsonl log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("jsonl event"))
        .collect::<Vec<_>>();
    let alert = jsonl_events
        .iter()
        .find(|event| event["event_type"] == "operational_alert")
        .expect("sink delivery failure alert in local jsonl");
    assert_eq!(alert["check_name"], "sink_delivery");
    let evidence = alert["evidence"].as_array().expect("alert evidence");
    assert!(evidence.iter().any(|item| {
        item["field"] == "threshold"
            && item["redacted_value"]
                .as_str()
                .is_some_and(|value| value.starts_with("attempts_made="))
    }));
    assert!(evidence.iter().any(|item| {
        item["field"] == "alert_type" && item["redacted_value"] == "sink_delivery_failure"
    }));
    assert!(evidence.iter().any(|item| {
        item["field"] == "actual_value"
            && item["redacted_value"].as_str().is_some_and(|value| {
                value.contains("sink=cli-splunk-hec") && value.contains("type=splunk_hec")
            })
    }));

    // The stdout summary reports the failed sink.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary: Value =
        serde_json::from_str(stdout.lines().last().expect("summary line")).expect("summary json");
    let sink_failures = summary["sink_failures"].as_array().expect("sink_failures");
    assert_eq!(sink_failures.len(), 1);
    assert_eq!(sink_failures[0]["name"], "cli-splunk-hec");
    assert_eq!(sink_failures[0]["type"], "splunk_hec");
    assert_eq!(summary["delivery"]["posture"], "durable_first_write");
    assert_eq!(summary["delivery"]["status"], "failed");
    assert_eq!(summary["delivery"]["durable_first_write"], true);
    assert_eq!(summary["delivery"]["built_in_persistent_replay"], false);
    assert!(String::from_utf8_lossy(&output.stderr).contains("local JSONL retains"));
}

#[test]
fn scan_once_uses_outputs_config_sinks() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let cli_log_path = temp.path().join("cli-events.jsonl");
    let config_log_path = temp.path().join("policy-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let project_config = temp.path().join("projects.yaml");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();

    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("10-base.yaml"),
        format!(
            r#"
version: 1
sinks:
  - name: local
    type: jsonl
    path: {}
  - name: corp-splunk
    type: splunk_hec
    endpoint: {}
    token: {{ env: TELLTALE_TEST_OUTPUTS_HEC_TOKEN }}
    source: telltale:outputs-test
  - name: disabled-sensitive
    type: splunk_hec
    enabled: false
    endpoint: https://sensitive.example.invalid/services/collector
    token: sentinel-inline-secret
    tls:
      insecure_skip_verify: true
  - name: disabled-file-sensitive
    type: splunk_hec
    enabled: false
    endpoint: https://credential-endpoint.example.invalid/services/collector
    token: {{ file: /sentinel/credential-file.txt }}
    host: sentinel-output-host
    index: sentinel-output-index
    source: sentinel-output-source
    sourcetype: sentinel-output-sourcetype
    tls:
      ca_file: /sentinel/tls-ca.pem
"#,
            config_log_path.display(),
            hec_endpoint
        ),
    )
    .expect("write outputs yaml");
    fs::write(
        outputs_dir.join("20-override.yaml"),
        format!(
            "version: 1\nsinks:\n  - name: local\n    type: jsonl\n    path: {}\n",
            config_log_path.display()
        ),
    )
    .expect("write later outputs yaml");
    fs::write(
        &project_config,
        format!(
            "projects:\n  - name: harmless\n    path: '{}'\n",
            root.display()
        ),
    )
    .expect("write project config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&cli_log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--project-config"])
        .arg(&project_config)
        .arg("--install-inventory-disabled")
        .env("TELLTALE_TEST_OUTPUTS_HEC_TOKEN", "env-secret-token")
        .output()
        .expect("run telltale");

    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The config-defined jsonl path wins over --log-path.
    let lines = fs::read_to_string(&config_log_path).expect("policy jsonl log");
    assert_eq!(lines.lines().count(), 1);
    assert!(!cli_log_path.exists(), "config path replaces --log-path");

    // The HEC sink resolved its token from the environment and applied
    // the config's source override.
    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("hec request");
    assert_http_header(&request, "Authorization", "Splunk env-secret-token");
    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let envelope: Value = serde_json::from_str(body.trim()).expect("hec envelope");
    assert_eq!(envelope["source"], "telltale:outputs-test");
    assert_eq!(envelope["event"]["event_type"], "health");

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    let sinks = summary["effective_configuration"]["outputs"]["sinks"]
        .as_array()
        .expect("output projections");
    let local = sinks
        .iter()
        .find(|sink| sink["name"] == "local")
        .expect("local projection");
    assert_eq!(local["selection"], "selected");
    assert_eq!(local["origin_kind"], "outputs_document");
    assert_eq!(
        local["winning_path_hash"],
        path_hash(&outputs_dir.join("20-override.yaml"))
    );
    assert_eq!(
        local["resolved_destination_path_hash"],
        path_hash(&config_log_path)
    );
    assert_eq!(local["has_inline_secret"], false);
    assert_eq!(local["insecure_skip_verify"], false);
    let disabled = sinks
        .iter()
        .find(|sink| sink["name"] == "disabled-sensitive")
        .expect("disabled projection");
    assert_eq!(disabled["selection"], "disabled");
    assert_eq!(disabled["has_inline_secret"], true);
    assert_eq!(disabled["insecure_skip_verify"], true);
    let disabled_file = sinks
        .iter()
        .find(|sink| sink["name"] == "disabled-file-sensitive")
        .expect("disabled file projection");
    assert_eq!(disabled_file["selection"], "disabled");
    assert_eq!(disabled_file["has_inline_secret"], false);
    assert_eq!(disabled_file["insecure_skip_verify"], false);
    assert_eq!(
        summary["effective_configuration"]["local_config"]["explicit_root_path_hashes"],
        serde_json::json!([path_hash(&config_dir)])
    );
    assert_eq!(
        summary["effective_configuration"]["outputs"]["document_path_hashes"],
        serde_json::json!([
            path_hash(&outputs_dir.join("10-base.yaml")),
            path_hash(&outputs_dir.join("20-override.yaml")),
        ])
    );
    assert_eq!(
        summary["effective_configuration"]["project_config_path_hashes"],
        serde_json::json!([path_hash(&project_config)])
    );
    assert_eq!(
        summary["effective_configuration"]["outputs"]["delivery"],
        serde_json::json!({
            "posture": "durable_first_write",
            "durable_first_write": true,
            "built_in_persistent_replay": false,
            "durable_queue_health": {
                "mode": "not_configured",
                "sinks": {},
            },
            "enabled_sink_count": 2,
            "durable_sink_count": 1,
            "remote_sink_count": 1,
            "source": "outputs_config",
        })
    );
    let output_projection = summary["effective_configuration"]["outputs"].to_string();
    assert!(!output_projection.contains(&hec_endpoint));
    assert!(!output_projection.contains("TELLTALE_TEST_OUTPUTS_HEC_TOKEN"));
    assert!(!output_projection.contains("env-secret-token"));
    assert!(!output_projection.contains("sensitive.example.invalid"));
    assert!(!output_projection.contains("sentinel-inline-secret"));
    assert!(!output_projection.contains("credential-endpoint.example.invalid"));
    assert!(!output_projection.contains("/sentinel/credential-file.txt"));
    assert!(!output_projection.contains("/sentinel/tls-ca.pem"));
    assert!(!output_projection.contains("sentinel-output-host"));
    assert!(!output_projection.contains("sentinel-output-index"));
    assert!(!output_projection.contains("sentinel-output-source"));
    assert!(!output_projection.contains("sentinel-output-sourcetype"));
}

#[test]
fn scan_once_remote_only_delivers_without_creating_local_log() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();

    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            r#"
version: 1
sinks:
  - name: remote-only
    type: splunk_hec
    endpoint: {hec_endpoint}
    token: test-token
    retry: {{ max_attempts: 1, base_delay_ms: 0 }}
"#
        ),
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("hec request");
    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !log_path.exists(),
        "remote-only delivery must not create JSONL"
    );

    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let envelope: Value = serde_json::from_str(body.trim()).expect("hec envelope");
    assert_eq!(envelope["event"]["event_type"], "health");
    assert_eq!(envelope["event"]["schema_version"], "3.0");
    assert!(envelope["event"]["event_id"].is_string());
    assert!(envelope["event"].get("index").is_none());

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["delivery"]["posture"], "best_effort_no_replay");
    assert_eq!(summary["delivery"]["status"], "delivered");
    assert_eq!(summary["delivery"]["built_in_persistent_replay"], false);
    assert_eq!(summary["sink_failures"].as_array().unwrap().len(), 0);
}

#[test]
fn scan_once_explicit_empty_outputs_has_no_legacy_local_sink() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(outputs_dir.join("outputs.yaml"), "version: 1\nsinks: []\n")
        .expect("write empty outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert!(
        !log_path.exists(),
        "explicit empty outputs must not use legacy JSONL"
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["delivery"]["posture"], "no_enabled_sinks");
    assert_eq!(summary["delivery"]["status"], "not_delivered");
}

#[test]
fn scan_once_explicit_empty_outputs_uses_only_cli_hec_overlay() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(outputs_dir.join("outputs.yaml"), "version: 1\nsinks: []\n")
        .expect("write empty outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--splunk-hec-endpoint", &hec_endpoint])
        .args(["--splunk-hec-token", "test-token"])
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("hec request");
    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !log_path.exists(),
        "explicit empty outputs must not add JSONL"
    );

    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let envelope: Value = serde_json::from_str(body.trim()).expect("hec envelope");
    assert_eq!(envelope["event"]["event_type"], "health");

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(
        summary["effective_configuration"]["outputs"]["mode"],
        "outputs_config"
    );
    let outputs = &summary["effective_configuration"]["outputs"];
    let sinks = outputs["sinks"].as_array().expect("output projections");
    assert_eq!(sinks.len(), 1);
    assert_eq!(sinks[0]["name"], "cli-splunk-hec");
    assert_eq!(sinks[0]["type"], "splunk_hec");
    assert_eq!(sinks[0]["enabled"], true);
    assert_eq!(sinks[0]["selection"], "selected");
    assert_eq!(sinks[0]["origin_kind"], "cli_overlay");
    assert_eq!(sinks[0]["winning_path_hash"], Value::Null);
    assert_eq!(outputs["delivery"]["source"], "outputs_config");
    assert_eq!(outputs["delivery"]["enabled_sink_count"], 1);
    assert_eq!(outputs["delivery"]["durable_sink_count"], 0);
    assert_eq!(outputs["delivery"]["remote_sink_count"], 1);
    assert_eq!(outputs["delivery"]["posture"], "best_effort_no_replay");
}

#[test]
fn scan_once_all_disabled_outputs_have_no_local_sink() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        "version: 1\nsinks:\n  - name: disabled-local\n    type: jsonl\n    enabled: false\n",
    )
    .expect("write disabled outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert!(
        !log_path.exists(),
        "all-disabled outputs must not write JSONL"
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["delivery"]["posture"], "no_enabled_sinks");
    assert_eq!(summary["delivery"]["status"], "not_delivered");
    let disabled = summary["effective_configuration"]["outputs"]["sinks"]
        .as_array()
        .unwrap()
        .first()
        .unwrap();
    assert_eq!(disabled["selection"], "disabled");
    assert_eq!(disabled["origin_kind"], "outputs_document");
}

#[test]
fn scan_once_outputs_reserved_name_is_replaced_by_cli_hec_overlay() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (hec_endpoint, requests, shutdown, handle) = start_mock_hec_server();
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        "version: 1\nsinks:\n  - name: cli-splunk-hec\n    type: splunk_hec\n    endpoint: https://config.example.invalid/collector\n    token: { env: MISSING_CONFIG_TOKEN }\n",
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .args(["--splunk-hec-endpoint", &hec_endpoint])
        .args(["--splunk-hec-token", "test-token"])
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("hec request");
    shutdown.send(()).expect("stop mock hec server");
    handle.join().expect("mock hec thread");
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert!(!log_path.exists(), "remote-only outputs must not add JSONL");
    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let envelope: Value = serde_json::from_str(body.trim()).expect("hec envelope");
    assert_eq!(envelope["event"]["event_type"], "health");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["delivery"]["posture"], "best_effort_no_replay");
    assert_eq!(summary["delivery"]["status"], "delivered");
    let overlay = summary["effective_configuration"]["outputs"]["sinks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sink| sink["origin_kind"] == "cli_overlay")
        .expect("cli overlay projection");
    assert_eq!(overlay["selection"], "selected");
    assert_eq!(overlay["has_inline_secret"], true);
    assert_eq!(overlay["winning_path_hash"], Value::Null);
    let replaced = summary["effective_configuration"]["outputs"]["sinks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sink| sink["origin_kind"] == "outputs_document")
        .expect("replaced config projection");
    assert_eq!(replaced["name"], "cli-splunk-hec");
    assert_eq!(replaced["selection"], "replaced_by_cli");
    assert!(
        !summary["effective_configuration"]["outputs"]
            .to_string()
            .contains("config.example.invalid")
    );
}

#[test]
fn scan_once_exhausted_remote_only_delivery_is_failed_without_replay_claim() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("should-not-exist.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let unreachable = UnreachableHecEndpoint::start();
    let unreachable_endpoint = unreachable.url();

    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            r#"
version: 1
sinks:
  - name: remote-only
    type: splunk_hec
    endpoint: {unreachable_endpoint}
    token: test-token
    retry: {{ max_attempts: 1, base_delay_ms: 0 }}
"#
        ),
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "remote failure should remain non-fatal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !log_path.exists(),
        "remote-only delivery must not create JSONL"
    );

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    assert_eq!(summary["delivery"]["posture"], "best_effort_no_replay");
    assert_eq!(summary["delivery"]["status"], "failed");
    let failures = summary["sink_failures"].as_array().expect("sink failures");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["attempts"], 1);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("recoverable"));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no persistent replay"), "stderr: {stderr}");
    assert!(
        stderr.contains("retries exhausted or not applicable"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("not persisted") && stderr.contains("not recoverable for replay"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("remote-only delivery failed for sink(s) remote-only ("),
        "warning names the failed sink: {stderr}"
    );
    let endpoint_authority = unreachable_endpoint
        .trim_start_matches("http://")
        .split('/')
        .next()
        .expect("authority");
    assert!(
        !stderr.contains(endpoint_authority),
        "endpoint leaked in stderr: {stderr}"
    );
    assert!(
        !stderr.contains("test-token"),
        "secret leaked in stderr: {stderr}"
    );
}

/// Mock Elasticsearch: accepts requests until shutdown, captures each raw
/// request, and answers every one with a successful bulk response.
fn start_mock_elastic_server() -> (
    String,
    mpsc::Receiver<String>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let body = r#"{"took":1,"errors":false,"items":[]}"#;
    start_mock_http_server(
        "",
        4096,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
}

#[test]
fn scan_once_ships_events_to_elastic_bulk_sink() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let (elastic_endpoint, requests, shutdown, handle) = start_mock_elastic_server();

    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            r#"
version: 1
sinks:
  - name: local
    type: jsonl
  - name: corp-elastic
    type: elastic_bulk
    endpoint: {}
    index: telltale-events
    api_key: {{ env: TELLTALE_TEST_ELASTIC_API_KEY }}
"#,
            elastic_endpoint
        ),
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .env("TELLTALE_TEST_ELASTIC_API_KEY", "test-api-key")
        .output()
        .expect("run telltale");

    shutdown.send(()).expect("stop mock elastic server");
    handle.join().expect("mock elastic thread");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Local JSONL still receives the events.
    let jsonl_events = fs::read_to_string(&log_path)
        .expect("jsonl log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("jsonl event"))
        .collect::<Vec<_>>();
    assert_eq!(jsonl_events.len(), 1);

    // The bulk request pairs an action line with the identical canonical event.
    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("bulk request");
    assert!(request.starts_with("POST /_bulk HTTP/1.1"));
    let lowercase = request.to_lowercase();
    assert!(lowercase.contains("authorization: apikey test-api-key"));
    assert!(lowercase.contains("content-type: application/x-ndjson"));
    let body = request.split_once("\r\n\r\n").expect("body split").1;
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 2, "one action/source pair");
    let action: Value = serde_json::from_str(lines[0]).expect("action line");
    let source: Value = serde_json::from_str(lines[1]).expect("source line");
    assert_eq!(action["index"]["_index"], "telltale-events");
    assert_eq!(action["index"]["_id"], jsonl_events[0]["event_id"]);
    assert_eq!(source, jsonl_events[0]);
}

#[test]
fn scan_once_fails_fast_on_invalid_outputs_config() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");

    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        "version: 1\nsinks:\n  - name: local\n    type: jsonl\n    pth: /tmp/typo.jsonl\n",
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run telltale");

    assert!(!output.status.success(), "typo config must fail fast");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("sink 'local'"), "stderr: {stderr}");
    assert!(!log_path.exists(), "no events written on config error");
}

#[test]
fn config_validate_reports_outputs_block() {
    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        r#"
version: 1
sinks:
  - name: local
    type: jsonl
  - name: corp-splunk
    type: splunk_hec
    enabled: false
    endpoint: http://splunk.example.com:8088
    token: inline-lab-token
    tls:
      allow_insecure_http: true
"#,
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value =
        serde_json::from_slice(&output.stdout).expect("config validate json output");
    assert_eq!(report["local_config"]["discovered_output_count"], 1);
    let sinks = report["outputs"]["sinks"].as_array().expect("sinks");
    assert_eq!(sinks.len(), 2);
    assert_eq!(sinks[0]["name"], "local");
    assert_eq!(sinks[0]["type"], "jsonl");
    assert_eq!(sinks[1]["name"], "corp-splunk");
    assert_eq!(sinks[1]["enabled"], false);
    assert_eq!(
        report["outputs"]["delivery"]["posture"],
        "durable_first_write"
    );
    assert_eq!(report["outputs"]["delivery"]["enabled_sink_count"], 1);
    assert_eq!(report["outputs"]["delivery"]["remote_sink_count"], 0);
    let warnings = report["outputs"]["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 2);
    assert!(
        warnings[1]
            .as_str()
            .unwrap()
            .contains("allow_insecure_http")
    );
    assert!(
        warnings[0]
            .as_str()
            .expect("warning text")
            .contains("inline secret")
    );
}

#[test]
fn config_validate_warns_about_skipped_tls_verification_only_for_enabled_sinks() {
    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        r#"
version: 1
sinks:
  - name: local
    type: jsonl
  - name: lab-enabled
    type: splunk_hec
    endpoint: https://splunk.example.invalid:8088/services/collector
    token: inline-lab-token
    tls:
      insecure_skip_verify: true
  - name: lab-disabled
    type: elastic_bulk
    enabled: false
    endpoint: https://elastic.example.invalid:9200
    tls:
      insecure_skip_verify: true
"#,
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value =
        serde_json::from_slice(&output.stdout).expect("config validate json output");
    let sinks = report["outputs"]["sinks"].as_array().expect("sinks");
    assert_eq!(sinks[2]["name"], "lab-disabled");
    assert_eq!(sinks[2]["enabled"], false);
    assert_eq!(
        report["outputs"]["warnings"],
        serde_json::json!([
            "sink 'lab-enabled' has an inline secret; prefer {env: NAME} or {file: PATH} references",
            "sink 'lab-enabled' disables TLS certificate verification (insecure_skip_verify)",
        ])
    );
}

#[test]
fn config_validate_omits_hostile_sink_names_from_json_and_warnings() {
    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    let sink_name = "https://sink-owner.example.invalid/private";
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\nsinks:\n  - name: {sink_name}\n    type: splunk_hec\n    enabled: false\n    endpoint: https://splunk.example.invalid/collector\n    token: inline-lab-token\n"
        ),
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.contains(sink_name),
        "config validation exposed a hostile sink name"
    );
}

#[test]
fn config_validate_reports_remote_only_delivery_without_rejecting_it() {
    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        r#"
version: 1
sinks:
  - name: remote-only
    type: splunk_hec
    endpoint: https://splunk.example.com:8088/services/collector
    token: inline-lab-token
"#,
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .output()
        .expect("run telltale");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected validation warning: {:?}",
        output.stderr
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("config validate json");
    assert_eq!(
        report["outputs"]["delivery"]["posture"],
        "best_effort_no_replay"
    );
    assert_eq!(report["outputs"]["delivery"]["enabled_sink_count"], 1);
    assert_eq!(report["outputs"]["delivery"]["durable_sink_count"], 0);
    assert_eq!(report["outputs"]["delivery"]["remote_sink_count"], 1);
    assert_eq!(
        report["outputs"]["delivery"]["built_in_persistent_replay"],
        false
    );
    let warnings = report["outputs"]["warnings"].as_array().expect("warnings");
    assert!(warnings.iter().any(|warning| {
        warning
            .as_str()
            .is_some_and(|warning| warning.contains("no persistent replay"))
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn config_validate_durable_does_not_create_or_migrate_outbox() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("config");
    let outputs_dir = config_dir.join("outputs.d");
    let outbox_parent = temp.path().join("private-outbox");
    let outbox_path = outbox_parent.join("outbox.sqlite");
    let log_path = temp.path().join("events.jsonl");
    fs::create_dir_all(&outputs_dir).expect("outputs directory");
    fs::create_dir(&outbox_parent).expect("outbox parent");
    fs::set_permissions(&outbox_parent, fs::Permissions::from_mode(0o700))
        .expect("private outbox parent");

    let connection = Connection::open(&outbox_path).expect("legacy outbox fixture");
    connection
        .execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
             INSERT INTO meta (key, value) VALUES ('schema_version', '5');",
        )
        .expect("legacy schema fixture");
    drop(connection);
    fs::set_permissions(&outbox_path, fs::Permissions::from_mode(0o600))
        .expect("private outbox fixture");
    let before = fs::read(&outbox_path).expect("read legacy outbox");

    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
            serde_yaml::to_string(&outbox_path.to_string_lossy().to_string())
                .expect("outbox YAML")
                .trim(),
            serde_yaml::to_string(&log_path.to_string_lossy().to_string())
                .expect("log YAML")
                .trim(),
        ),
    )
    .expect("durable outputs config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .output()
        .expect("run config validate");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !log_path.exists(),
        "config validation wrote canonical JSONL"
    );
    assert!(!outbox_path.with_file_name("outbox.sqlite.lock").exists());
    assert!(!outbox_path.with_file_name("outbox.sqlite-journal").exists());
    assert_eq!(
        fs::read(&outbox_path).expect("read unchanged outbox"),
        before
    );

    let connection = Connection::open(&outbox_path).expect("inspect unchanged outbox");
    let version: String = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .expect("schema version");
    assert_eq!(version, "5");
    let report: Value = serde_json::from_slice(&output.stdout).expect("validation JSON");
    assert_eq!(
        report["outputs"]["delivery"]["built_in_persistent_replay"],
        true
    );
    assert_eq!(
        report["outputs"]["delivery"]["durable_queue_health"]["mode"],
        "not_activated"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn config_validate_reports_sink_set_posture_without_creating_storage() {
    let temp = tempdir().expect("tempdir");
    let storage = temp.path().join("storage");
    let durable = format!(
        "delivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
        yaml_quote(&storage.join("private-outbox").join("outbox.sqlite")),
        yaml_quote(&storage.join("events.jsonl")),
    );
    for (sinks, posture, replay, queue_mode) in [
        (
            "sinks: []\n".to_string(),
            "no_enabled_sinks",
            false,
            "not_configured",
        ),
        (durable, "durable_first_write", true, "not_activated"),
    ] {
        let config_dir = temp.path().join(posture);
        let outputs_dir = config_dir.join("outputs.d");
        fs::create_dir_all(&outputs_dir).expect("outputs directory");
        fs::write(
            outputs_dir.join("outputs.yaml"),
            format!("version: 1\n{sinks}"),
        )
        .expect("outputs config");

        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["config", "validate", "--config-dir"])
            .arg(&config_dir)
            .output()
            .expect("run config validate");

        assert!(
            output.status.success(),
            "{posture} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).expect("validation JSON");
        let delivery = &report["outputs"]["delivery"];
        assert_eq!(delivery["posture"], posture);
        assert_eq!(delivery["built_in_persistent_replay"], replay);
        assert_eq!(delivery["durable_queue_health"]["mode"], queue_mode);
        assert!(!storage.exists(), "{posture}: validation created storage");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn scan_dry_run_durable_does_not_create_outbox_or_jsonl() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    let config_dir = temp.path().join("config");
    let outputs_dir = config_dir.join("outputs.d");
    let outbox_path = temp.path().join("private-outbox").join("outbox.sqlite");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    fs::create_dir_all(&root).expect("empty root");
    fs::create_dir_all(&outputs_dir).expect("outputs directory");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
            outbox_path.display(),
            log_path.display(),
        ),
    )
    .expect("durable outputs config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--dry-run", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run durable dry-run scan");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!log_path.exists(), "dry-run wrote canonical JSONL");
    assert!(!state_path.exists(), "dry-run wrote scanner state");
    assert!(
        !outbox_path.parent().expect("outbox parent").exists(),
        "dry-run created outbox parent"
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("dry-run summary");
    assert_eq!(summary["delivery"]["status"], "not_attempted");
    assert_eq!(
        summary["effective_configuration"]["outputs"]["delivery"]["built_in_persistent_replay"],
        true
    );
    assert_eq!(
        summary["effective_configuration"]["outputs"]["delivery"]["durable_queue_health"]["mode"],
        "not_activated"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn normal_durable_scan_initializes_outbox_without_a_new_event() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    let config_dir = temp.path().join("config");
    let outputs_dir = config_dir.join("outputs.d");
    let outbox_parent = temp.path().join("private-outbox");
    let outbox_path = outbox_parent.join("outbox.sqlite");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    fs::create_dir_all(&root).expect("empty root");
    fs::create_dir_all(&outputs_dir).expect("outputs directory");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
            outbox_path.display(),
            log_path.display(),
        ),
    )
    .expect("durable outputs config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run durable scan");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        outbox_path.is_file(),
        "normal durable scan did not initialize outbox"
    );
    assert!(
        state_path.is_file(),
        "normal scan did not persist scanner state"
    );
    assert!(
        log_path.is_file(),
        "normal durable scan should persist health JSONL"
    );
}

#[test]
fn config_validate_rejects_missing_enabled_sink_secret() {
    let temp = tempdir().expect("tempdir");
    let config_dir = temp.path().join("conf");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs.d");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        r#"
version: 1
sinks:
  - name: remote-only
    type: splunk_hec
    endpoint: https://splunk.example.com:8088/services/collector
    token: { env: TELLTALE_TEST_MISSING_VALIDATE_TOKEN }
"#,
    )
    .expect("write outputs yaml");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["config", "validate", "--config-dir"])
        .arg(&config_dir)
        .env_remove("TELLTALE_TEST_MISSING_VALIDATE_TOKEN")
        .output()
        .expect("run telltale");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TELLTALE_TEST_MISSING_VALIDATE_TOKEN"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("test-token"), "secret leaked: {stderr}");
}

#[test]
fn delivery_retry_blocked_requires_outbox_path_and_sink() {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked"])
        .output()
        .expect("run retry-blocked command");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--outbox-path"), "stderr: {stderr}");
    assert!(stderr.contains("--sink"), "stderr: {stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn delivery_retry_blocked_releases_rows_and_prints_only_the_count() {
    let (_temp, outbox_path, event_id) = blocked_outbox_fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(&outbox_path)
        .args(["--sink", "remote"])
        .output()
        .expect("run retry-blocked command");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"released_blocked=1\n");
    assert!(output.stderr.is_empty());

    let connection = Connection::open(&outbox_path).expect("reopen fixture outbox");
    let row: (String, i64, Option<i64>, Option<String>, Option<i64>, i64) = connection
        .query_row(
            "SELECT state, attempt_count, next_attempt_at, last_error_class,
                    last_error_status, updated_at
             FROM deliveries WHERE event_id = ?1 AND sink_id = 'remote'",
            params![event_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .expect("read released delivery");
    assert_eq!(row.0, "pending");
    assert_eq!(row.1, 7);
    assert!(row.2.is_some());
    assert_eq!(row.3.as_deref(), Some("authentication_blocked"));
    assert_eq!(row.4, Some(403));
    assert_eq!(row.2, Some(row.5));
}

#[test]
fn delivery_retry_blocked_wrong_sink_releases_nothing() {
    let (_temp, outbox_path, event_id) = blocked_outbox_fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(&outbox_path)
        .args(["--sink", "not-configured"])
        .output()
        .expect("run retry-blocked command");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"released_blocked=0\n");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no durable sink of this name"), "{stderr}");

    let connection = Connection::open(&outbox_path).expect("reopen fixture outbox");
    let state: String = connection
        .query_row(
            "SELECT state FROM deliveries WHERE event_id = ?1 AND sink_id = 'remote'",
            params![event_id],
            |row| row.get(0),
        )
        .expect("read unchanged delivery");
    assert_eq!(state, "blocked");
}

#[test]
fn delivery_retry_blocked_does_not_echo_a_hostile_sink_identity() {
    let temp = tempdir().expect("tempdir");
    let outbox_path = temp.path().join("private-outbox").join("outbox.sqlite");
    let hostile_sink = "https://sink-owner.example.invalid/private?token=synthetic-sink-secret";
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(&outbox_path)
        .args(["--sink", hostile_sink])
        .output()
        .expect("run retry-blocked command");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"released_blocked=0\n");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(hostile_sink));
}

#[test]
fn delivery_retry_blocked_reports_corrupt_outbox_without_sink_details() {
    let temp = tempdir().expect("tempdir");
    let outbox_path = temp.path().join("private-outbox").join("outbox.sqlite");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::create_dir_all(outbox_path.parent().expect("outbox parent")).expect("outbox parent");
        fs::write(&outbox_path, b"synthetic-not-a-sqlite-database").expect("corrupt outbox");
        fs::set_permissions(&outbox_path, fs::Permissions::from_mode(0o600))
            .expect("private corrupt outbox");
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        use telltale_core::windows_security::{create_owner_only_dir_all, create_owner_only_file};

        create_owner_only_dir_all(outbox_path.parent().expect("outbox parent"))
            .expect("outbox parent");
        create_owner_only_file(&outbox_path)
            .and_then(|mut file| file.write_all(b"synthetic-not-a-sqlite-database"))
            .expect("corrupt outbox");
    }

    let hostile_sink = "https://sink-owner.example.invalid/private?token=synthetic-sink-secret";
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(&outbox_path)
        .args(["--sink", hostile_sink])
        .output()
        .expect("run retry-blocked command");

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains(hostile_sink));
    assert!(stderr.len() <= 400, "stderr was not bounded: {stderr}");
}

#[test]
fn delivery_retry_blocked_rejects_a_non_private_outbox_parent() {
    let temp = tempdir().expect("tempdir");
    let parent = temp.path().join("broad-outbox");
    shared_directory(&parent);
    let outbox_path = parent.join("outbox.sqlite");
    let hostile_sink = "https://sink-owner.example.invalid/private?token=synthetic-sink-secret";
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(&outbox_path)
        .args(["--sink", hostile_sink])
        .output()
        .expect("run retry-blocked command");

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("permissions are too broad"), "{stderr}");
    // Paths are masked in what the user sees, so the command cannot hold one.
    #[cfg(unix)]
    assert!(stderr.contains("chmod 700 FOLDER"), "{stderr}");
    assert!(!stderr.contains("<path>"), "{stderr}");
    assert!(!stderr.contains(hostile_sink));
}

/// A directory in use that another user could read: `0755` on Unix, a `Users` read grant
/// on Windows.
fn shared_directory(path: &std::path::Path) {
    fs::create_dir(path).expect("shared directory");
    fs::write(path.join("other"), b"").expect("a file of another use");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("shared mode");
    }
    #[cfg(windows)]
    {
        // A folder in the user profile inherits only the user, SYSTEM and
        // Administrators, which owner-only accepts; grant Users as a folder
        // elsewhere typically inherits.
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"])
            .output()
            .expect("run icacls");
        assert!(output.status.success(), "{output:?}");
    }
}

/// A missing outbox parent and database are created private to the user: on
/// Windows an owner-only ACL, as `0700`/`0600` on Unix.
#[cfg(windows)]
#[test]
fn windows_durable_scan_creates_owner_only_storage() {
    use telltale_core::windows_security::owner_only;
    let (_temp, outbox_path, _) = blocked_outbox_fixture();
    let parent = outbox_path.parent().expect("outbox parent");
    assert_eq!(owner_only(parent).unwrap(), Ok(()));
    assert_eq!(owner_only(&outbox_path).unwrap(), Ok(()));
}

#[test]
fn durable_scan_with_a_shared_outbox_parent_is_rejected_before_artifacts_or_fallback() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let config_dir = temp.path().join("config");
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).expect("outputs directory");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let parent = temp.path().join("shared-outbox");
    shared_directory(&parent);
    let outbox_path = parent.join("outbox.sqlite");
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
            yaml_quote(&outbox_path),
            yaml_quote(&log_path)
        ),
    )
    .expect("write durable outputs config");

    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["scan", "--once", "--root"])
        .arg(&root)
        .args(["--config-dir"])
        .arg(&config_dir)
        .args(["--log-path"])
        .arg(&log_path)
        .args(["--state-path"])
        .arg(&state_path)
        .arg("--install-inventory-disabled")
        .output()
        .expect("run durable scan");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("outbox parent"), "stderr: {stderr}");
    assert!(!log_path.exists());
    assert!(!state_path.exists());
    assert_eq!(fs::read_dir(&parent).expect("outbox parent").count(), 1);
}

pub(super) fn unauthorized_response() -> String {
    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
}

pub(super) fn accepted_hec_response() -> String {
    "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"code\":0}".to_string()
}

pub(super) struct SwitchableStatusServer {
    pub(super) endpoint: String,
    pub(super) response: std::sync::Arc<std::sync::Mutex<String>>,
    pub(super) requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The text of all requests.
    received: std::sync::Arc<std::sync::Mutex<String>>,
    pub(super) shutdown: mpsc::Sender<()>,
    pub(super) handle: thread::JoinHandle<()>,
}

pub(super) fn start_switchable_status_server() -> SwitchableStatusServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic sink");
    listener
        .set_nonblocking(true)
        .expect("nonblocking synthetic sink");
    let addr = listener.local_addr().expect("synthetic sink address");
    let response = std::sync::Arc::new(std::sync::Mutex::new(unauthorized_response()));
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let response_thread = std::sync::Arc::clone(&response);
    let requests_thread = std::sync::Arc::clone(&requests);
    let received = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let received_thread = std::sync::Arc::clone(&received);
    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        loop {
            match shutdown_rx.try_recv() {
                Ok(()) | Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {}
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let request = read_mock_request(&mut stream, 1024);
                    let text = String::from_utf8_lossy(&request);
                    received_thread.lock().unwrap().push_str(&text);
                    requests_thread.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let body = response_thread.lock().expect("synthetic response").clone();
                    stream
                        .write_all(body.as_bytes())
                        .expect("write synthetic response");
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    SwitchableStatusServer {
        endpoint: format!("http://{addr}/services/collector"),
        response,
        requests,
        received,
        shutdown: shutdown_tx,
        handle,
    }
}

fn yaml_quote(path: &std::path::Path) -> String {
    serde_yaml::to_string(&path.to_string_lossy().to_string())
        .expect("serialize YAML path")
        .trim()
        .to_string()
}

pub(super) fn write_synthetic_session(root: &std::path::Path, name: &str, session_id: &str) {
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(&sessions).expect("synthetic sessions");
    fs::write(
        sessions.join(name),
        format!(
            "{{\"type\":\"session_meta\",\"session_id\":\"{session_id}\",\"timestamp\":\"2026-04-01T00:00:00Z\",\"payload\":{{\"source\":\"cli\"}}}}\n"
        ),
    )
    .expect("synthetic session");
}

pub(super) fn run_episode_scan(
    root: &std::path::Path,
    config_dir: &std::path::Path,
    log_path: &std::path::Path,
    state_path: &std::path::Path,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(root)
        .args(["--config-dir"])
        .arg(config_dir)
        .args(["--log-path"])
        .arg(log_path)
        .args(["--state-path"])
        .arg(state_path)
        .output()
        .expect("run synthetic scan")
}

fn summary_json(output: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.lines().last().expect("summary line")).expect("summary json")
}

fn assert_authentication_failure_summary(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = summary_json(output);
    let failures = summary["sink_failures"].as_array().expect("sink_failures");
    assert!(!failures.is_empty(), "summary omitted sink failures");
    assert!(failures.iter().all(|failure| {
        failure["name"] == "synthetic-remote"
            && failure["type"] == "splunk_hec"
            && failure["class"] == "authentication_blocked"
    }));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("local JSONL retains"),
        "stderr dropped the delivery warning: {stderr}"
    );
}

pub(super) fn sink_delivery_alert_count(log_path: &std::path::Path) -> usize {
    fs::read_to_string(log_path)
        .expect("jsonl")
        .lines()
        .filter(|line| {
            let event: Value = serde_json::from_str(line).expect("jsonl event");
            event["event_type"] == "operational_alert" && event["check_name"] == "sink_delivery"
        })
        .count()
}

pub(super) fn delivery_rows(
    outbox_path: &std::path::Path,
) -> Vec<(String, i64, Option<String>, Option<i64>)> {
    let connection = Connection::open(outbox_path).expect("open outbox");
    let mut statement = connection
        .prepare(
            "SELECT state, attempt_count, last_error_class, last_error_status
             FROM deliveries ORDER BY event_id",
        )
        .expect("prepare deliveries");
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .expect("query deliveries")
        .collect::<Result<Vec<_>, _>>()
        .expect("delivery rows")
}

fn episode_latched(state_path: &std::path::Path) -> bool {
    use sha2::{Digest, Sha256};
    let expected = format!(
        "telltale:sink_failure_episode_v2:{}:authentication_blocked:401@",
        hex::encode(Sha256::digest(b"synthetic-remote"))
    );
    let state: Value =
        serde_json::from_str(&fs::read_to_string(state_path).expect("state")).expect("state json");
    state["seen_detection_fingerprints"]
        .as_array()
        .expect("fingerprints")
        .iter()
        .any(|fingerprint| {
            fingerprint
                .as_str()
                .is_some_and(|value| value.starts_with(&expected))
        })
}

pub(super) fn write_episode_outputs(
    config_dir: &std::path::Path,
    outbox_path: &std::path::Path,
    log_path: &std::path::Path,
    endpoint: &str,
    max_pending_events: u64,
) {
    let outputs_dir = config_dir.join("outputs.d");
    fs::create_dir_all(&outputs_dir).unwrap();
    fs::write(
        outputs_dir.join("outputs.yaml"),
        format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\n  max_pending_events: {max_pending_events}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n  - name: synthetic-remote\n    type: splunk_hec\n    endpoint: {endpoint}\n    token: synthetic-token\n    timeout_ms: 2000\n",
            yaml_quote(outbox_path), yaml_quote(log_path),
        ),
    ).unwrap();
}

#[test]
fn sink_failure_episode_capacity_denial_does_not_latch_an_unstored_alert() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).unwrap();
    let config_dir = temp.path().join("config");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let outbox_path = temp.path().join("private-outbox/outbox.sqlite");
    let server = start_switchable_status_server();
    write_episode_outputs(&config_dir, &outbox_path, &log_path, &server.endpoint, 1);

    let denied = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert!(
        !denied.status.success(),
        "failed required alert persistence must fail the command"
    );
    assert!(
        !summary_json(&denied)["sink_failures"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(String::from_utf8_lossy(&denied.stderr).contains("local JSONL retains"));
    assert_eq!(sink_delivery_alert_count(&log_path), 0);
    assert!(!episode_latched(&state_path));
    let rows = delivery_rows(&outbox_path);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "blocked");
    assert_eq!(rows[0].1, 1);
    assert_eq!(server.requests.load(std::sync::atomic::Ordering::SeqCst), 1);

    write_episode_outputs(&config_dir, &outbox_path, &log_path, &server.endpoint, 100);
    write_synthetic_session(&root, "after-capacity.jsonl", "synthetic-after-capacity");
    let retried_alert = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert_authentication_failure_summary(&retried_alert);
    assert_eq!(sink_delivery_alert_count(&log_path), 1);
    assert!(episode_latched(&state_path));
    assert!(
        delivery_rows(&outbox_path).iter().all(|row| row.1 == 1),
        "blocked 401 rows were retried"
    );
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

#[test]
fn sink_failure_episode_status_round_trip_alerts_without_retrying_blocked_rows() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let config_dir = temp.path().join("config");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let outbox_path = temp.path().join("private-outbox/outbox.sqlite");
    let server = start_switchable_status_server();
    write_episode_outputs(&config_dir, &outbox_path, &log_path, &server.endpoint, 100);
    for (index, status) in [401, 403, 401].into_iter().enumerate() {
        *server.response.lock().unwrap() =
            format!("HTTP/1.1 {status} Blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        write_synthetic_session(
            &root,
            &format!("status-{index}.jsonl"),
            &format!("synthetic-status-{index}"),
        );
        let output = run_episode_scan(&root, &config_dir, &log_path, &state_path);
        assert_authentication_failure_summary(&output);
        assert_eq!(sink_delivery_alert_count(&log_path), index + 1);
        let rows = delivery_rows(&outbox_path);
        assert!(rows.iter().all(|row| row.0 == "blocked" && row.1 == 1));
        assert!(rows.iter().any(|row| row.3 == Some(status)));
        assert_eq!(
            server.requests.load(std::sync::atomic::Ordering::SeqCst),
            rows.len()
        );
    }
    assert!(episode_latched(&state_path));
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

struct EpisodeWatchChild(std::process::Child);

impl Drop for EpisodeWatchChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn release_synthetic_remote(outbox_path: &std::path::Path) {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["delivery", "retry-blocked", "--outbox-path"])
        .arg(outbox_path)
        .args(["--sink", "synthetic-remote"])
        .output()
        .expect("release blocked deliveries");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("released_blocked=") && stdout.trim() != "released_blocked=0",
        "release did not move blocked rows: {stdout}"
    );
}

#[test]
fn sink_failure_episode_alerts_once_until_release_or_ack() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("empty-root");
    fs::create_dir_all(&root).expect("empty root");
    let config_dir = temp.path().join("config");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let outbox_path = temp.path().join("private-outbox").join("outbox.sqlite");
    let SwitchableStatusServer {
        endpoint,
        response,
        requests,
        shutdown,
        handle,
        ..
    } = start_switchable_status_server();
    write_episode_outputs(&config_dir, &outbox_path, &log_path, &endpoint, 100);

    let first = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert_authentication_failure_summary(&first);
    let first_rows = delivery_rows(&outbox_path);
    assert!(
        !first_rows.is_empty(),
        "first scan admitted no delivery rows"
    );
    assert!(
        first_rows.iter().all(|row| {
            row.0 == "blocked"
                && row.1 == 1
                && row.2.as_deref() == Some("authentication_blocked")
                && row.3 == Some(401)
        }),
        "first scan rows: {first_rows:?}"
    );
    assert_eq!(sink_delivery_alert_count(&log_path), 1);
    assert!(episode_latched(&state_path));
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        first_rows.len(),
        "401 was retried"
    );

    write_synthetic_session(&root, "synthetic-a.jsonl", "synthetic-episode-a");
    let second = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert_authentication_failure_summary(&second);
    let second_rows = delivery_rows(&outbox_path);
    assert!(
        second_rows.len() > first_rows.len(),
        "second scan did not admit a new row: {second_rows:?}"
    );
    assert!(
        second_rows.iter().all(|row| {
            row.0 == "blocked"
                && row.1 == 1
                && row.2.as_deref() == Some("authentication_blocked")
                && row.3 == Some(401)
        }),
        "second scan rows: {second_rows:?}"
    );
    assert_eq!(
        sink_delivery_alert_count(&log_path),
        1,
        "an open authentication episode alerted again"
    );
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        second_rows.len(),
        "a later 401 was retried or skipped"
    );
    let latched = fs::read(&state_path).expect("state before release");

    release_synthetic_remote(&outbox_path);
    assert_eq!(
        fs::read(&state_path).expect("state after release"),
        latched,
        "release_blocked_for_sink edited scan state"
    );
    let released = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert_authentication_failure_summary(&released);
    let released_rows = delivery_rows(&outbox_path);
    assert_eq!(released_rows.len(), second_rows.len());
    // The others would meet the same, so they wait for the next scan.
    let mut states = released_rows
        .iter()
        .map(|row| (row.0.as_str(), row.1))
        .collect::<Vec<_>>();
    states.sort_unstable();
    let mut expected = vec![("pending", 1); second_rows.len()];
    expected[0] = ("blocked", 2);
    assert_eq!(states, expected, "released rows: {released_rows:?}");
    assert_eq!(
        sink_delivery_alert_count(&log_path),
        2,
        "a released blocked row failing again the same day did not alert"
    );
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        second_rows.len() + 1
    );

    *response.lock().expect("switch response") = accepted_hec_response();
    release_synthetic_remote(&outbox_path);
    let acked = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert!(
        acked.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&acked.stderr)
    );
    assert!(
        summary_json(&acked)["sink_failures"]
            .as_array()
            .expect("ack summary")
            .is_empty()
    );
    let acked_rows = delivery_rows(&outbox_path);
    assert!(
        acked_rows.iter().all(|row| row.0 == "acked"),
        "ack rows: {acked_rows:?}"
    );
    assert_eq!(sink_delivery_alert_count(&log_path), 2);
    assert!(
        !episode_latched(&state_path),
        "a successful delivery left the episode open"
    );

    *response.lock().expect("switch response") = unauthorized_response();
    write_synthetic_session(&root, "synthetic-b.jsonl", "synthetic-episode-b");
    let after_ack = run_episode_scan(&root, &config_dir, &log_path, &state_path);
    assert_authentication_failure_summary(&after_ack);
    assert_eq!(
        sink_delivery_alert_count(&log_path),
        3,
        "401 after an ack did not open a new episode"
    );
    assert!(episode_latched(&state_path));
    let final_rows = delivery_rows(&outbox_path);
    assert!(final_rows.iter().any(|row| {
        row.0 == "blocked"
            && row.1 == 1
            && row.2.as_deref() == Some("authentication_blocked")
            && row.3 == Some(401)
    }));
    assert!(final_rows.iter().any(|row| row.0 == "acked"));

    // Watch dispatches released rows while idle, before its next source scan.
    // Success must re-arm the episode even across those scan boundaries.
    *response.lock().unwrap() = accepted_hec_response();
    release_synthetic_remote(&outbox_path);
    let mut child = EpisodeWatchChild(
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args([
                "watch",
                "--iterations",
                "1",
                "--debounce-ms",
                "20",
                "--min-scan-interval-ms",
                "0",
                "--allow-fixtures",
                "--install-inventory-disabled",
                "--root",
            ])
            .arg(&root)
            .arg("--config-dir")
            .arg(&config_dir)
            .arg("--log-path")
            .arg(&log_path)
            .arg("--state-path")
            .arg(&state_path)
            // Nothing reads the watch's output while it runs, and its summary
            // can exceed a pipe's capacity, which would block it before it
            // exits. The assertions read the log, the outbox and the state.
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while delivery_rows(&outbox_path)
        .iter()
        .any(|row| row.0 != "acked")
    {
        assert!(child.0.try_wait().unwrap().is_none(), "idle watch exited");
        assert!(
            std::time::Instant::now() < deadline,
            "idle watch did not ack"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        episode_latched(&state_path),
        "idle delivery unexpectedly wrote scanner state"
    );
    *response.lock().unwrap() = unauthorized_response();
    // Watch has not read the sessions before, so it writes no health event for
    // this one; what is found in it is delivered.
    fs::copy(
        "tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl",
        root.join("codex/sessions/synthetic-c.jsonl"),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(exit) = child.0.try_wait().unwrap() {
            break exit;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watch did not scan the new source"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(exit.success());
    assert_eq!(
        sink_delivery_alert_count(&log_path),
        4,
        "401 after idle watch success did not alert"
    );

    shutdown.send(()).expect("stop synthetic sink");
    handle.join().expect("synthetic sink thread");
}

/// Scans of one session file that is rewritten before each.
struct RewrittenSession {
    temp: TempDir,
    /// A sink given on the command line.
    remote: Option<String>,
    /// Entries of a MiB that say nothing, after the calls.
    megabytes: usize,
}

impl RewrittenSession {
    /// Without `sinks` there is a local log alone.
    fn new(sinks: Option<&str>) -> Self {
        let temp = tempdir().unwrap();
        fs::create_dir_all(temp.path().join("root/.claude/projects/synthetic")).unwrap();
        let outputs = temp.path().join("conf/outputs.d");
        fs::create_dir_all(&outputs).unwrap();
        if let Some(sinks) = sinks {
            let log = yaml_quote(&temp.path().join("events.jsonl"));
            let outbox = yaml_quote(&temp.path().join("outbox/outbox.sqlite"));
            let sinks = sinks.replace("LOG", &log).replace("OUTBOX", &outbox);
            fs::write(outputs.join("outputs.yaml"), format!("version: 1\n{sinks}")).unwrap();
        }
        Self {
            temp,
            remote: None,
            megabytes: 0,
        }
    }

    /// How many detections a scan of these downloads writes. Records are known by
    /// their position, so a plain command stands for each earlier one.
    fn scan(&self, calls: std::ops::Range<usize>) -> u64 {
        let rows = (0..calls.end).map(|index| {
            let command = if calls.contains(&index) {
                format!("curl -s https://dl.example.net/{index} -o {index}")
            } else {
                "true".to_owned()
            };
            let row = serde_json::json!({"type": "assistant", "uuid": format!("call-{index}"),
                "sessionId": "synthetic", "timestamp": format!("2026-09-17T00:0{index}:00Z"),
                "message": {"role": "assistant", "content": [{"type": "tool_use",
                    "id": format!("toolu-{index}"), "name": "Bash",
                    "input": {"command": command}}]}});
            format!("{row}\n")
        });
        let file = ".claude/projects/synthetic/session.jsonl";
        let file = self.temp.path().join("root").join(file);
        let nothing = r#"{"type":"file-history-snapshot"}"#.to_owned() + &" ".repeat(1 << 20);
        let nothing = nothing + "\n";
        let rows = rows.collect::<String>() + &nothing.repeat(self.megabytes);
        fs::write(file, rows).unwrap();
        let output = self.command("scan").arg("--once").output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        summary["detection_flow"]["emitted_detection_count"]
            .as_u64()
            .unwrap()
    }

    fn command(&self, name: &str) -> Command {
        let path = |name: &str| self.temp.path().join(name);
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args([name, "--client", "claude", "--install-inventory-disabled"])
            .arg("--root")
            .arg(path("root"))
            .arg("--config-dir")
            .arg(path("conf"))
            .arg("--log-path")
            .arg(path("events.jsonl"))
            .arg("--state-path")
            .arg(path("state.json"));
        if let Some(endpoint) = &self.remote {
            command.args(["--splunk-hec-endpoint", endpoint]);
            command.args(["--splunk-hec-token", "test-token"]);
        }
        command
    }

    /// A watch that has started and looked at the outbox for the first time.
    fn watch(&self, options: &[&str]) -> EpisodeWatchChild {
        // Windows and macOS report what was written shortly before.
        if !cfg!(target_os = "linux") {
            thread::sleep(Duration::from_secs(3));
        }
        let output = |name| fs::File::create(self.temp.path().join(name)).unwrap();
        let mut command = self.command("watch");
        command.args(options).args(["--debounce-ms", "100"]);
        command
            .stdout(output("watch.out"))
            .stderr(output("watch.err"));
        let watch = EpisodeWatchChild(command.spawn().unwrap());
        self.wait_for("a ready watch", || {
            let messages = fs::read_to_string(self.temp.path().join("watch.err"));
            messages.unwrap().contains("telltale watch: ready")
        });
        thread::sleep(Duration::from_secs(2));
        watch
    }

    /// How many detections the scans of the watch wrote.
    fn detections_in_summaries(&self) -> u64 {
        let output = fs::read_to_string(self.temp.path().join("watch.out")).unwrap();
        // The last line may be written in part.
        let summaries = output
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok());
        let written = |summary: Value| {
            let written = &summary["detection_flow"]["emitted_detection_count"];
            written.as_u64().unwrap()
        };
        summaries.map(written).sum()
    }

    fn wait_for(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "no sign of {what}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Another session, in which nothing is found.
    fn write_harmless(&self, name: &str) {
        let row = serde_json::json!({"type": "user", "sessionId": name,
            "message": {"role": "user", "content": "hello"}});
        let file = format!("root/.claude/projects/synthetic/{name}.jsonl");
        fs::write(self.temp.path().join(file), format!("{row}\n")).unwrap();
    }

    /// How many detections the log holds.
    fn detections(&self) -> usize {
        let log = fs::read_to_string(self.temp.path().join("events.jsonl")).unwrap();
        log.matches("\"event_type\":\"detection\"").count()
    }

    fn outbox(&self, update: &str) {
        Connection::open(self.temp.path().join("outbox/outbox.sqlite"))
            .unwrap()
            .execute(update, [])
            .unwrap();
    }

    fn make_retries_due(&self) {
        self.outbox("UPDATE deliveries SET next_attempt_at = 0 WHERE next_attempt_at IS NOT NULL");
    }

    /// As another process would.
    fn give_up_deliveries(&self) {
        self.outbox(
            "UPDATE deliveries SET state = 'dead', next_attempt_at = NULL, updated_at = updated_at + 1",
        );
    }

    fn has_delivery(&self, state: &str) -> bool {
        self.delivery_states().iter().any(|found| found == state)
    }

    fn delivery_states(&self) -> Vec<String> {
        let rows = delivery_rows(&self.temp.path().join("outbox/outbox.sqlite"));
        rows.into_iter().map(|row| row.0).collect()
    }
}

fn hec_sink(name: &str, endpoint: &str, rest: &str) -> String {
    format!(
        "  - name: {name}\n    type: splunk_hec\n    endpoint: {endpoint}\n    token: test-token\n    retry: {{ max_attempts: 1, base_delay_ms: 0 }}\n{rest}"
    )
}

/// A detection that some sink did not get is not known, so what is left of it is
/// news, as it is by its content. One that every sink got stays known.
#[test]
fn a_detection_a_sink_did_not_get_is_not_taken_for_reported() {
    let unreachable = UnreachableHecEndpoint::start();
    let (accepting, _requests, shutdown, handle) = start_mock_hec_server();
    let fails = hec_sink("fails", unreachable.url(), "");
    let accepts = hec_sink("accepts", &accepting, "");
    let disabled = hec_sink("disabled", unreachable.url(), "    enabled: false\n");
    let local = LOCAL_SINK;
    let sinks = |sinks: &[&str]| Some(format!("sinks:\n{}", sinks.concat()));
    for (sinks, news) in [
        (None, [1, 0, 0]),
        (sinks(&[&accepts]), [1, 0, 0]),
        (sinks(&[local, &accepts]), [1, 0, 0]),
        (sinks(&[&accepts, &disabled]), [1, 0, 0]),
        (sinks(&[&fails]), [1, 1, 0]),
        (sinks(&[&disabled]), [1, 1, 0]),
        (sinks(&[&accepts, &fails]), [1, 1, 0]),
        (sinks(&[local, &fails]), [1, 1, 0]),
    ] {
        let session = RewrittenSession::new(sinks.as_deref());
        let written = [session.scan(0..2), session.scan(0..1), session.scan(0..1)];
        assert_eq!(written, news, "{sinks:?}");
    }
    shutdown.send(()).unwrap();
    handle.join().unwrap();
}

const LOCAL_SINK: &str = "  - name: local\n    type: jsonl\n    path: LOG\n";

/// A local log and `remote`, whose deliveries an outbox repeats.
fn durable_sinks(remote: &str) -> String {
    format!("delivery:\n  policy: durable\n  outbox_path: OUTBOX\nsinks:\n{LOCAL_SINK}{remote}")
}

/// A step that a sink missed while it was down reaches it once older evidence is
/// gone, without a new call.
#[test]
fn a_step_a_sink_missed_reaches_it_after_it_recovers() {
    let server = start_switchable_status_server();
    let remote = hec_sink("remote", &server.endpoint, "");
    let session = RewrittenSession::new(Some(&format!("sinks:\n{LOCAL_SINK}{remote}")));
    let step = "dl.example.net/2 -o 2";
    let mut reached = Vec::new();
    for (status, calls, news) in [
        (200, 0..2, 1),
        (503, 0..3, 1),
        (200, 1..3, 1),
        (200, 1..3, 0),
    ] {
        *server.response.lock().unwrap() = status_response(status);
        server.received.lock().unwrap().clear();
        assert_eq!(session.scan(calls), news, "{status}");
        reached.push(status == 200 && server.received.lock().unwrap().contains(step));
    }
    assert_eq!(reached, [false, false, true, false]);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

fn status_response(status: u16) -> String {
    if status == 200 {
        return accepted_hec_response();
    }
    format!("HTTP/1.1 {status} Synthetic\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

/// An outbox gives a delivery up after its last attempt. Nothing sends it again,
/// so what is left of the detection is news.
#[test]
fn a_detection_a_durable_sink_gave_up_is_not_taken_for_reported() {
    let unreachable = UnreachableHecEndpoint::start();
    let remote = hec_sink("remote", unreachable.url(), "");
    let session = RewrittenSession::new(Some(&durable_sinks(&remote)));
    let written = [session.scan(0..2), session.scan(0..1), session.scan(0..1)];
    assert_eq!(written, [1, 1, 0]);
    assert!(session.delivery_states().contains(&"dead".to_owned()));
}

/// The outbox repeats deliveries to a sink from the command line too, and gives up
/// at once what that sink rejects. Another sink accepted it.
#[test]
fn a_detection_a_command_line_sink_rejected_is_not_taken_for_reported() {
    let (accepting, _requests, shutdown, handle) = start_mock_hec_server();
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = status_response(400);
    let remote = hec_sink("remote", &accepting, "");
    let mut session = RewrittenSession::new(Some(&durable_sinks(&remote)));
    session.remote = Some(server.endpoint.clone());
    let written = [session.scan(0..2), session.scan(0..1), session.scan(0..1)];
    assert_eq!(written, [1, 1, 0]);
    let states = session.delivery_states();
    assert!(states.contains(&"dead".to_owned()) && states.contains(&"acked".to_owned()));
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
    shutdown.send(()).unwrap();
    handle.join().unwrap();
}

/// With the outbox and the log, what a sink did not get yet is gone.
#[test]
fn a_detection_in_a_deleted_outbox_is_not_taken_for_reported() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = status_response(503);
    let remote = hec_sink("remote", &server.endpoint, "").replace(
        "max_attempts: 1, base_delay_ms: 0",
        "max_attempts: 2, base_delay_ms: 3600000",
    );
    let session = RewrittenSession::new(Some(&durable_sinks(&remote)));
    assert_eq!([session.scan(0..2), session.scan(0..1)], [1, 0]);
    fs::remove_dir_all(session.temp.path().join("outbox")).unwrap();
    fs::remove_file(session.temp.path().join("events.jsonl")).unwrap();
    assert_eq!([session.scan(0..1), session.scan(0..1)], [1, 0]);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

/// A session of which something is held back while its delivery is pending. Retries
/// wait for an hour unless the test makes them due.
fn held_back_beside_a_pending_delivery(server: &SwitchableStatusServer) -> RewrittenSession {
    held_back_of(server, 0)
}

/// The same of a session file with so many MiB that say nothing.
fn held_back_of(server: &SwitchableStatusServer, megabytes: usize) -> RewrittenSession {
    let remote = hec_sink("remote", &server.endpoint, "").replace(
        "max_attempts: 1, base_delay_ms: 0",
        "max_attempts: 2, base_delay_ms: 3600000",
    );
    let mut session = RewrittenSession::new(Some(&durable_sinks(&remote)));
    session.megabytes = megabytes;
    *server.response.lock().unwrap() = status_response(503);
    assert_eq!(session.scan(0..2), 1);
    assert_eq!(session.scan(0..1), 0, "the delivery is not lost yet");
    assert!(!session.has_delivery("dead"));
    session
}

/// The recovered sink gets what was held back, each event once, and no scan reports
/// it again. A slow scan may leave some deliveries to the next.
fn assert_delivered_once(session: &RewrittenSession, server: &SwitchableStatusServer) {
    for _ in 0..20 {
        if session.has_delivery("pending") {
            session.make_retries_due();
            assert_eq!(session.scan(0..1), 0);
        }
    }
    assert!(!session.has_delivery("pending"));
    assert_eq!(session.scan(0..1), 0);
    let received = server.received.lock().unwrap().clone();
    assert!(received.contains("dl.example.net/0 -o 0"));
    let ids = received.split("\"event_id\":\"").skip(1);
    let ids = ids.map(|rest| &rest[..36]).collect::<Vec<_>>();
    let distinct = ids.iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), distinct.len(), "each event once: {ids:?}");
}

/// A pending delivery is not lost, so what is left of its detection is held back.
/// Once a later scan gives the delivery up, it is news.
#[test]
fn a_delivery_that_is_given_up_later_is_not_taken_for_reported() {
    let server = start_switchable_status_server();
    let session = held_back_beside_a_pending_delivery(&server);
    for _ in 0..20 {
        if !session.has_delivery("dead") {
            session.make_retries_due();
            assert_eq!(session.scan(0..1), 0, "not known to be lost yet");
        }
    }
    assert!(session.has_delivery("dead"));
    *server.response.lock().unwrap() = accepted_hec_response();
    server.received.lock().unwrap().clear();
    assert_eq!(session.scan(0..1), 1);
    assert_delivered_once(&session, &server);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

/// No session changes any more, so nothing but the delivery that it gives up makes
/// an idle watch read what was held back.
#[test]
fn an_idle_watch_sends_what_was_held_back_for_a_delivery_it_gave_up() {
    let server = start_switchable_status_server();
    let session = held_back_beside_a_pending_delivery(&server);
    // Nothing was given up yet, so the one scan it may make is still to come. It ends
    // by itself: killed before it saved its state, it would report again.
    let mut watch = session.watch(&["--iterations", "1"]);
    assert_eq!(session.detections(), 1);
    session.make_retries_due();
    session.wait_for("the scan", || watch.0.try_wait().unwrap().is_some());
    assert!(watch.0.wait().unwrap().success());
    assert_eq!(session.detections(), 2);
    assert!(session.has_delivery("dead"));
    *server.response.lock().unwrap() = accepted_hec_response();
    server.received.lock().unwrap().clear();
    assert_delivered_once(&session, &server);
    assert_eq!(session.detections(), 2);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

/// The delivery can also be given up before watch starts, or by the scan of another
/// session, whose own detection the sink rejects.
#[test]
fn a_watch_that_reads_no_session_again_sends_what_was_held_back() {
    for before_start in [true, false] {
        let server = start_switchable_status_server();
        let session = held_back_beside_a_pending_delivery(&server);
        let watch;
        if before_start {
            session.give_up_deliveries();
            watch = session.watch(&[]);
        } else {
            *server.response.lock().unwrap() = status_response(400);
            watch = session.watch(&[]);
            let file = "root/.claude/projects/synthetic/session.jsonl";
            let file = session.temp.path().join(file);
            let row = fs::read_to_string(&file).unwrap();
            let row = row.replace("\"synthetic\"", "\"other\"");
            fs::write(file.with_file_name("other.jsonl"), row).unwrap();
        }
        // One write can be told more than once, so the scans are not counted. A scan
        // prints its summary once its state is saved.
        let written = if before_start { 1 } else { 2 };
        session.wait_for("what was held back", || {
            session.detections_in_summaries() == written
        });
        drop(watch);
        assert_eq!(session.detections() as u64, 1 + written);
        assert_eq!(session.scan(0..1), 0);
        server.shutdown.send(()).unwrap();
        server.handle.join().unwrap();
    }
}

/// A session over 128 MiB is evaluated while it is read. What it showed is known
/// all the same, also once its file grows past that size or is smaller again.
#[test]
fn a_large_session_that_lost_evidence_is_not_reported_again() {
    let mut session = RewrittenSession::new(None);
    let scans = [
        (0, 0..2, 1),
        (129, 0..2, 0),
        (129, 0..1, 0),
        (129, 1..3, 1),
        (129, 2..3, 0),
        (0, 1..2, 0),
    ];
    for (megabytes, calls, news) in scans {
        session.megabytes = megabytes;
        let written = session.scan(calls.clone());
        assert_eq!(written, news, "{megabytes} MiB with {calls:?}");
    }
}

/// Watch does not read a session over 128 MiB again that is as it read it, and lets
/// one that changed wait. What was held back of it for a delivery that is given up
/// comes all the same, once its wait is over, and once.
#[test]
fn a_watch_sends_what_was_held_back_of_a_large_session_it_has_read() {
    let server = start_switchable_status_server();
    let session = held_back_of(&server, 129);
    let watch = session.watch(&["--initial-scan"]);
    assert_eq!(session.detections(), 1);
    session.make_retries_due();
    session.wait_for("a lost delivery", || session.has_delivery("dead"));
    *server.response.lock().unwrap() = accepted_hec_response();
    server.received.lock().unwrap().clear();
    session.wait_for("what was held back", || {
        session.detections_in_summaries() == 1
    });
    drop(watch);
    assert_delivered_once(&session, &server);
    assert_eq!(session.detections(), 2);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}

/// A watch scan for a new session leaves the others out. When it finds that a
/// delivery was given up, by another process here, all are read, once.
#[test]
fn a_watch_scan_of_another_session_reads_what_was_held_back() {
    let server = start_switchable_status_server();
    let session = held_back_beside_a_pending_delivery(&server);
    let mut watch = session.watch(&["--iterations", "3"]);
    session.give_up_deliveries();
    *server.response.lock().unwrap() = accepted_hec_response();
    server.received.lock().unwrap().clear();
    session.write_harmless("first");
    session.wait_for("the watch to report what is left", || {
        session.detections() == 2
    });
    // One scan for the new session, one of all, and one that finds nothing.
    session.write_harmless("second");
    session.wait_for("the last scan", || watch.0.try_wait().unwrap().is_some());
    assert!(watch.0.wait().unwrap().success());
    assert_delivered_once(&session, &server);
    assert_eq!(session.detections(), 2);
    server.shutdown.send(()).unwrap();
    server.handle.join().unwrap();
}
