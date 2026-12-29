//! A log write that fails on a full disk, in both delivery modes.

use super::*;
use crate::sinks::{
    SwitchableStatusServer, accepted_hec_response, delivery_rows, start_switchable_status_server,
};
use std::path::PathBuf;
use std::process::Output;
use tempfile::TempDir;

struct Setup {
    temp: TempDir,
}

impl Setup {
    /// A log, and what `outputs` adds, in which OUTBOX stands for the outbox.
    fn new(outputs: &str) -> Self {
        let temp = tempdir().expect("tempdir");
        let setup = Self { temp };
        for directory in ["root/.claude/projects/synthetic", "conf/outputs.d"] {
            fs::create_dir_all(setup.path(directory)).expect("directory");
        }
        let quoted = |name| serde_json::to_string(&setup.path(name)).expect("path");
        let log = quoted("events.jsonl");
        let outputs = outputs.replace("OUTBOX", &quoted("outbox/outbox.sqlite"));
        let outputs =
            format!("version: 1\n{outputs}  - name: canonical\n    type: jsonl\n    path: {log}\n");
        fs::write(setup.path("conf/outputs.d/outputs.yaml"), outputs).expect("outputs");
        setup
    }

    fn durable(server: &SwitchableStatusServer, retry: &str) -> Self {
        Self::new(&format!(
            "delivery:\n  policy: durable\n  outbox_path: OUTBOX\nsinks:\n  - name: remote\n    type: splunk_hec\n    endpoint: {}\n    token: test-token\n    retry: {retry}\n",
            server.endpoint
        ))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// A session with one detection.
    fn session(&self, name: &str) {
        let row = serde_json::json!({"type": "assistant", "uuid": name, "sessionId": name,
            "timestamp": "2026-09-17T00:00:00Z", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": name, "name": "Bash",
                    "input": {"command": "curl -s https://dl.example.net/x -o x"}}]}});
        let file = format!("root/.claude/projects/synthetic/{name}.jsonl");
        fs::write(self.path(&file), format!("{row}\n")).expect("session");
    }

    fn command(&self, name: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command.arg(name);
        for (option, name) in [
            ("--log-path", "events.jsonl"),
            ("--state-path", "state.json"),
        ] {
            command.arg(option).arg(self.path(name));
        }
        command
    }

    fn scan_command(&self) -> Command {
        let mut command = self.command("scan");
        command.args(["--once", "--client", "claude"]);
        command.args(["--allow-fixtures", "--install-inventory-disabled"]);
        command.arg("--root").arg(self.path("root"));
        command.arg("--config-dir").arg(self.path("conf"));
        command
    }

    fn scan(&self) -> Value {
        json(self.scan_command().output().expect("scan"))
    }

    fn status(&self) -> Value {
        let mut command = self.command("status");
        command
            .arg("--outbox-path")
            .arg(self.path("outbox/outbox.sqlite"));
        json(command.output().expect("status"))
    }

    fn retry_blocked(&self, arguments: &[&str]) -> String {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args(["delivery", "retry-blocked", "--sink", "remote"])
            .args(arguments)
            .arg("--outbox-path")
            .arg(self.path("outbox/outbox.sqlite"));
        let output = command.output().expect("retry-blocked");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("text")
    }

    fn detections(&self) -> usize {
        let log = fs::read_to_string(self.path("events.jsonl")).unwrap_or_default();
        log.matches("\"event_type\":\"detection\"").count()
    }

    fn all_deliveries(&self) -> usize {
        delivery_rows(&self.path("outbox/outbox.sqlite")).len()
    }

    fn deliveries(&self, state: &str) -> usize {
        let rows = delivery_rows(&self.path("outbox/outbox.sqlite"));
        rows.iter().filter(|row| row.0 == state).count()
    }
}

fn json(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON")
}

fn stop(server: SwitchableStatusServer) {
    server.shutdown.send(()).expect("shutdown");
    server.handle.join().expect("server");
}

/// Run a scan that cannot let any file grow beyond `limit`, rounded down to 512 bytes.
/// Ignoring the signal leaves a failed write, as on a full disk.
fn scan_with_file_limit(setup: &Setup, limit: usize) -> Output {
    let scan = setup.scan_command();
    Command::new("/bin/sh")
        .args(["-c", r#"trap "" XFSZ; ulimit -f "$1"; shift; exec "$@""#])
        .args(["sh", &(limit / 512).to_string()])
        .arg(scan.get_program())
        .args(scan.get_args())
        .output()
        .expect("scan on a full disk")
}

/// The disk fills up in the middle of a write and has room again later.
#[test]
fn a_disk_that_was_full_once_costs_no_event() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = accepted_hec_response();
    for setup in [
        Setup::new("sinks:\n"),
        Setup::durable(&server, "{ max_attempts: 3 }"),
    ] {
        setup.session("first");
        setup.scan();
        // Larger than the other files, so that the limit is met by the log alone.
        let log = setup.path("events.jsonl");
        let written = fs::read(&log).expect("log");
        let full = written.repeat(400_000 / written.len() + 1);
        fs::write(&log, &full).expect("longer log");

        setup.session("second");
        let output = scan_with_file_limit(&setup, full.len() + 600 + 511);
        assert!(!output.status.success(), "{output:?}");
        assert!(fs::read(&log).expect("log") == full, "something is left");

        setup.scan();
        let log = fs::read_to_string(&log).expect("log");
        let of_second = log.lines().filter(|line| {
            let event: Value = serde_json::from_str(line).expect("whole record");
            event["event_type"] == "detection" && line.contains("\"second\"")
        });
        assert_eq!(of_second.count(), 1);
    }
    stop(server);
}

/// The receiver takes everything, so one scan delivers what it found.
#[test]
fn one_scan_delivers_its_events_to_a_receiver_that_takes_them() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = accepted_hec_response();
    let setup = Setup::durable(&server, "{ max_attempts: 3 }");
    for index in 0..60 {
        setup.session(&format!("session-{index}"));
    }
    let summary = setup.scan();
    let rows = delivery_rows(&setup.path("outbox/outbox.sqlite"));
    assert!(rows.len() > 60, "{rows:?}");
    assert!(rows.iter().all(|row| row.0 == "acked"), "{rows:?}");
    assert_eq!(summary["delivery"]["status"], "delivered");
    stop(server);
}

/// The sinks of the outputs change while a receiver is away. Detection goes on, and
/// what waited goes to the sink of its name once there is one again.
#[test]
fn a_changed_set_of_sinks_stops_nothing() {
    let [away, other] = [(); 2].map(|()| start_switchable_status_server());
    let refused = "HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    *away.response.lock().unwrap() = refused.to_owned();
    *other.response.lock().unwrap() = accepted_hec_response();
    let setup = Setup::durable(&away, "{ max_attempts: 9, base_delay_ms: 1 }");
    let config = setup.path("conf/outputs.d/outputs.yaml");
    let original = fs::read_to_string(&config).expect("outputs");
    let renamed = original
        .replace(&away.endpoint, &other.endpoint)
        .replace("name: remote", "name: second");
    // Less room than what waits needs.
    let small = "policy: durable\n  max_pending_events: 8";
    let original_but_small = original.replace("policy: durable", small);
    // As by mistake: the durable policy is left without a sink.
    let disabled = original.replace("name: remote", "name: remote\n    enabled: false");
    let requests =
        |server: &SwitchableStatusServer| server.requests.load(std::sync::atomic::Ordering::SeqCst);
    let scan = |outputs: &str, session: &str| {
        fs::write(&config, outputs).expect("outputs");
        let found = setup.detections();
        setup.session(session);
        let output = setup.scan_command().output().expect("scan");
        let told = String::from_utf8_lossy(&output.stderr).into_owned();
        let summary = json(output);
        assert!(setup.detections() > found, "{session}: {told}");
        (told, summary)
    };
    for session in 0..9 {
        setup.session(&format!("session-{session}"));
    }
    scan(&original, "first");
    let (waiting, tried) = (setup.deliveries("pending"), requests(&away));
    assert!(waiting > 8, "{waiting}");

    let (told, summary) = scan(&renamed, "second");
    let warning = format!(
        "sink remote is no longer configured: it does not get what scans find from now on. {waiting} waiting"
    );
    assert!(told.contains(&warning), "{told}");
    assert_eq!(summary["delivery"]["status"], "delivered");
    let (told, _) = scan(&renamed, "third");
    assert_eq!(told, "", "told once");
    assert_eq!(setup.deliveries("pending"), waiting);
    assert_eq!(requests(&away), tried);
    let status = setup.status();
    let remote = &status["durable_queue_health"]["sinks"]["remote"];
    assert_eq!(remote["resting_count"], waiting);
    let reasons = status["attention_reasons"].as_array().expect("reasons");
    assert!(reasons.contains(&"delivery_resting".into()), "{status}");
    assert_eq!(setup.retry_blocked(&[]), "released_blocked=0\n");

    // The name is back before the receiver is. No scan is refused for that.
    let (told, summary) = scan(&original_but_small, "fourth");
    assert!(told.contains("sink remote is configured again"), "{told}");
    assert_eq!(summary["delivery"]["status"], "failed");
    assert!(setup.deliveries("pending") > waiting);
    *away.response.lock().unwrap() = accepted_hec_response();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (_, summary) = scan(&original_but_small, "with the receiver");
    assert_eq!(summary["delivery"]["status"], "delivered");
    assert_eq!(setup.deliveries("pending"), 0);
    assert!(requests(&away) >= tried + waiting);

    let known = delivery_rows(&setup.path("outbox/outbox.sqlite")).len();
    scan(&disabled, "fifth");
    scan(&original, "sixth");
    assert_eq!(setup.deliveries("pending"), 0);
    assert!(delivery_rows(&setup.path("outbox/outbox.sqlite")).len() > known);
    stop(away);
    stop(other);
}

/// Someone deletes logs while durable delivery is off. The scan that meets it says so,
/// and no later one.
#[test]
fn a_missing_log_is_told_once() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = accepted_hec_response();
    let setup = Setup::durable(&server, "{ max_attempts: 3 }");
    let config = setup.path("conf/outputs.d/outputs.yaml");
    let rotation = "    rotation: { max_size_bytes: 1, keep: 9 }\n";
    let durable = fs::read_to_string(&config).expect("outputs") + rotation;
    let log = serde_json::to_string(&setup.path("events.jsonl")).expect("path");
    let local = format!(
        "version: 1\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {log}\n{rotation}"
    );
    let scan = |outputs: &str, session: &str| {
        fs::write(&config, outputs).expect("outputs");
        setup.session(session);
        let output = setup.scan_command().output().expect("scan");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).expect("text")
    };
    let rotated = |counter: &str| {
        let mut names = fs::read_dir(setup.temp.path()).expect("logs").flatten();
        let name = names.find(|entry| {
            let name = entry.file_name().into_string().expect("name");
            name.starts_with("events-") && name.ends_with(&format!("{counter}.jsonl"))
        });
        name.expect("rotated log").path()
    };
    assert_eq!(scan(&durable, "a"), "");
    for session in ["b", "c", "d", "e"] {
        assert_eq!(scan(&local, session), "");
    }
    fs::remove_file(rotated(".2")).expect("delete a rotated log");
    fs::remove_file(setup.path("events.jsonl")).expect("delete the active log");
    let told = scan(&local, "f");
    assert!(told.contains("the local JSONL was gone"), "{told}");
    assert_eq!(scan(&local, "g"), "");
    let told = scan(&durable, "h");
    assert!(told.contains("is missing before events-"), "{told}");
    assert_eq!(told.lines().count(), 1, "{told}");
    assert_eq!(scan(&durable, "i"), "");
    stop(server);
}

/// Someone deletes the active log while durable delivery is on. Every later scan goes on,
/// says it once and sends nothing twice.
#[test]
fn a_deleted_active_log_stops_no_scan() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() = accepted_hec_response();
    for rotation in ["", "    rotation: { max_size_bytes: 1, keep: 9 }\n"] {
        let setup = Setup::durable(&server, "{ max_attempts: 3 }");
        let config = setup.path("conf/outputs.d/outputs.yaml");
        let outputs = fs::read_to_string(&config).expect("outputs") + rotation;
        fs::write(&config, outputs).expect("outputs");
        let rows = || delivery_rows(&setup.path("outbox/outbox.sqlite")).len();
        let requests = || server.requests.load(std::sync::atomic::Ordering::SeqCst);
        let before = requests();
        let scan = |session: &str| {
            setup.session(session);
            let output = setup.scan_command().output().expect("scan");
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stderr).expect("text")
        };
        for session in ["a", "b", "c"] {
            assert_eq!(scan(session), "");
        }
        let known = rows();
        fs::remove_file(setup.path("events.jsonl")).expect("delete the active log");
        let told = scan("d");
        assert!(told.contains("the log last read is gone"), "{told}");
        assert_eq!(told.matches("warning: ").count(), 1, "{told}");
        assert!(rows() > known);
        assert_eq!(scan("e"), "");
        assert_eq!(requests() - before, rows(), "each event is sent once");
    }
    stop(server);
}

/// The alert about a sink is written after the state was saved, so the next scan does
/// not find its events again. It has to fail visibly and be raised by the next failure.
#[test]
fn an_alert_that_finds_the_disk_full_is_raised_again() {
    let server = start_switchable_status_server();
    *server.response.lock().unwrap() =
        "HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
    let alerts = |setup: &Setup| {
        let log = fs::read_to_string(setup.path("events.jsonl")).expect("log");
        let events = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("whole record"));
        events
            .filter(|event| event["check_name"] == "sink_delivery")
            .count()
    };
    for durable in [false, true] {
        let new = || {
            let retry = "{ max_attempts: 1, base_delay_ms: 1 }";
            let setup = if durable {
                Setup::durable(&server, retry)
            } else {
                Setup::new(&format!(
                    "sinks:\n  - name: remote\n    type: splunk_hec\n    endpoint: {}\n    token: test-token\n    retry: {retry}\n",
                    server.endpoint
                ))
            };
            // The log is the largest file and passes the limit first.
            let blank = Setup::new("sinks:\n");
            blank.session("blank");
            blank.scan();
            let written = fs::read(blank.path("events.jsonl")).expect("log");
            fs::write(
                setup.path("events.jsonl"),
                written.repeat(400_000 / written.len() + 1),
            )
            .expect("longer log");
            setup.session("first");
            setup
        };
        // How long the log gets, and that an alert is its last line.
        let whole = new();
        let before = fs::metadata(whole.path("events.jsonl")).expect("log").len() as usize;
        whole.scan();
        assert_ne!(alerts(&whole), 0);
        let log = fs::read_to_string(whole.path("events.jsonl")).expect("log");
        let last = log.lines().last().expect("alert").len();
        assert!(log.lines().last().expect("line").contains("sink_delivery"));
        let added = log.len() - before;

        let setup = new();
        let before = fs::metadata(setup.path("events.jsonl")).expect("log").len() as usize;
        // Rounded down to 512 bytes, the limit is within the alert.
        assert!(last > 700, "{last}");
        let output = scan_with_file_limit(&setup, before + added - 60);
        assert!(!output.status.success(), "{output:?}");
        assert!(setup.path("state.json").exists(), "the state was saved");
        assert_eq!(alerts(&setup), 0);
        let log = fs::read_to_string(setup.path("events.jsonl")).expect("log");
        assert!(log.ends_with('\n') && log.contains("\"first\""));

        setup.session("second");
        setup.scan();
        assert_ne!(alerts(&setup), 0, "durable: {durable}");
    }
    stop(server);
}

/// A later scan that sends all it found does not make an earlier event delivered.
#[test]
fn a_scan_and_status_tell_what_is_not_delivered() {
    for (retry, state, scan, reason) in [
        (
            "{ max_attempts: 9, base_delay_ms: 3600000 }",
            "pending",
            "pending",
            "delivery_pending",
        ),
        (
            "{ max_attempts: 1, base_delay_ms: 1 }",
            "dead",
            "delivered",
            "delivery_given_up",
        ),
    ] {
        let server = start_switchable_status_server();
        *server.response.lock().unwrap() =
            "HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let setup = Setup::durable(&server, retry);
        setup.session("first");
        assert_eq!(setup.scan()["delivery"]["status"], "failed");
        assert_ne!(setup.deliveries(state), 0);

        *server.response.lock().unwrap() = accepted_hec_response();
        setup.session("second");
        let summary = setup.scan();
        assert_eq!(summary["sink_failures"], serde_json::json!([]));
        assert_eq!(summary["delivery"]["status"], scan);
        // What waits is normal for a while.
        let outbox =
            rusqlite::Connection::open(setup.path("outbox/outbox.sqlite")).expect("outbox");
        outbox
            .execute("UPDATE events SET created_at = created_at - 3600", [])
            .expect("an hour later");
        let status = setup.status();
        assert_eq!(status["attention_required"], true, "{state}");
        let reasons = status["attention_reasons"].as_array().expect("reasons");
        assert!(reasons.contains(&reason.into()), "{reasons:?}");

        if state == "dead" {
            let found = setup.detections();
            let told = setup.retry_blocked(&["--given-up"]);
            assert_eq!(
                told,
                format!(
                    "released_given_up={} refused_for_good=0\n",
                    setup.deliveries("pending")
                )
            );
            setup.scan();
            assert_eq!(setup.deliveries("acked"), setup.all_deliveries());
            // They are not found again because fewer are given up now.
            assert_eq!(setup.detections(), found);
            assert_eq!(setup.status()["attention_required"], false);
        }
        stop(server);
    }
}
