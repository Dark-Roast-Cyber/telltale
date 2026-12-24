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
