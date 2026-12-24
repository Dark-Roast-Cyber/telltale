//! What an operator learns from the health events of `telltale watch`, where no
//! session holds a finding.

use super::*;
use crate::sinks::{
    accepted_hec_response, delivery_rows, release_synthetic_remote, run_episode_scan,
    sink_delivery_alert_count, start_switchable_status_server, unauthorized_response,
    write_episode_outputs, write_synthetic_session,
};

/// A receiver that refuses deliveries again, after one accepted while watch was
/// idle, is reported with the next health event: that of a new session once
/// watch has read every other, or that of a heartbeat.
#[test]
fn a_health_event_tells_of_a_receiver_that_fails_again() {
    for option in [
        &["--initial-scan"][..],
        &["--health-heartbeat-interval-seconds", "2"],
    ] {
        let temp = tempdir().unwrap();
        let root = temp.path().join("stores");
        let config = temp.path().join("config");
        let log = temp.path().join("events.jsonl");
        let state = temp.path().join("state.json");
        let outbox = temp.path().join("private-outbox/outbox.sqlite");
        let server = start_switchable_status_server();
        write_episode_outputs(&config, &outbox, &log, &server.endpoint, 100);
        write_synthetic_session(&root, "old.jsonl", "synthetic-old");
        assert_success(&run_episode_scan(&root, &config, &log, &state));
        assert_eq!(sink_delivery_alert_count(&log), 1);
        let health = || {
            let events = log_events(&log);
            let health = events.iter().filter(|e| e["event_type"] == "health");
            health.count()
        };

        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args(["watch", "--allow-fixtures", "--install-inventory-disabled"])
            .args(["--debounce-ms", "20", "--min-scan-interval-ms", "0"])
            .args(option)
            .arg("--root")
            .arg(&root)
            .arg("--config-dir")
            .arg(&config)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state);
        let mut watch = WatchProcess::spawn(command);
        let mut wait_until = |done: &dyn Fn() -> bool, what: &str| {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !done() {
                if Instant::now() > deadline {
                    watch.fail(what);
                }
                thread::sleep(Duration::from_millis(20));
            }
        };
        *server.response.lock().unwrap() = accepted_hec_response();
        release_synthetic_remote(&outbox);
        let delivered = || delivery_rows(&outbox).iter().all(|row| row.0 == "acked");
        wait_until(&delivered, "idle watch did not deliver");
        assert_eq!(sink_delivery_alert_count(&log), 1);

        let before = health();
        *server.response.lock().unwrap() = unauthorized_response();
        if option.len() == 1 {
            write_synthetic_session(&root, "new.jsonl", "synthetic-new");
        }
        let told = || sink_delivery_alert_count(&log) == 2;
        wait_until(&told, "a receiver that failed again was not reported");
        // The failure can be that of a heartbeat written just before.
        wait_until(&|| health() > before, "no health event was written");
        drop(watch);
        server.shutdown.send(()).unwrap();
        server.handle.join().unwrap();
    }
}

/// Watch sends a delivery, and then another process keeps its outcome from being
/// recorded. To wait and try again would send it each time.
#[test]
fn a_delivery_whose_outcome_cannot_be_recorded_is_sent_once() {
    for hold in ["BEGIN IMMEDIATE", "BEGIN; SELECT * FROM meta"] {
        let temp = tempdir().unwrap();
        let root = temp.path().join("stores");
        let config = temp.path().join("config");
        let log = temp.path().join("events.jsonl");
        let state = temp.path().join("state.json");
        let outbox = temp.path().join("private-outbox/outbox.sqlite");
        let server = start_switchable_status_server();
        *server.response.lock().unwrap() = accepted_hec_response();
        write_episode_outputs(&config, &outbox, &log, &server.endpoint, 100);
        let mut outputs = fs::OpenOptions::new()
            .append(true)
            .open(config.join("outputs.d/outputs.yaml"))
            .unwrap();
        writeln!(
            outputs,
            "    retry: {{ max_attempts: 9, base_delay_ms: 3000 }}"
        )
        .unwrap();
        drop(outputs);
        write_synthetic_session(&root, "old.jsonl", "synthetic-old");
        assert_success(&run_episode_scan(&root, &config, &log, &state));

        *server.response.lock().unwrap() =
            "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string();
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .args(["watch", "--allow-fixtures", "--install-inventory-disabled"])
            .args(["--debounce-ms", "20", "--min-scan-interval-ms", "0"])
            .arg("--root")
            .arg(&root)
            .arg("--config-dir")
            .arg(&config)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state);
        let mut watch = WatchProcess::spawn(command);
        let session = root.join("codex/sessions/new.jsonl");
        fs::write(session, UC001_POSITIVE).unwrap();
        watch.next_summary(Duration::from_secs(60));
        let waiting = delivery_rows(&outbox);
        assert!(waiting.iter().any(|row| row.0 == "pending" && row.1 > 0));

        let other = rusqlite::Connection::open(&outbox).unwrap();
        other.busy_timeout(Duration::from_secs(20)).unwrap();
        other.execute_batch(hold).unwrap();
        let sent = || server.requests.load(std::sync::atomic::Ordering::SeqCst);
        let before = sent();
        // As before watch waited for locks: it ends, and says why.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = watch.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "sent {} times", sent() - before);
            thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(status.code(), Some(1));
        assert_eq!(sent() - before, 1, "{hold}");
        server.shutdown.send(()).unwrap();
        server.handle.join().unwrap();
    }
}
