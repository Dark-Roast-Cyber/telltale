//! Health emission without sources and the opt-in liveness heartbeat.

use super::*;

const HEALTH_HEARTBEAT_MARKER: &str = "telltale:health_heartbeat_v1@";

/// Synthetic store for the opt-in liveness heartbeat. With `durable`, events
/// go through a durable outbox, so an idle watch also wakes for delivery.
struct HeartbeatStore {
    temp: tempfile::TempDir,
    root: std::path::PathBuf,
    sessions: std::path::PathBuf,
    log: std::path::PathBuf,
    state: std::path::PathBuf,
    config: Option<std::path::PathBuf>,
}

impl HeartbeatStore {
    fn new(durable: bool) -> Self {
        let temp = tempdir().expect("tempdir");
        let root = temp.path().join("stores");
        let sessions = root.join("codex/sessions/2026/04");
        fs::create_dir_all(&sessions).expect("codex sessions dir");
        fs::write(sessions.join("uc001-positive.jsonl"), UC001_POSITIVE).expect("session fixture");
        let runtime = temp.path().join("runtime");
        fs::create_dir_all(&runtime).expect("runtime dir");
        let log = runtime.join("events.jsonl");
        let config = durable.then(|| {
            let config = temp.path().join("config");
            fs::create_dir_all(config.join("outputs.d")).expect("outputs dir");
            let yaml = |path: &Path| {
                serde_yaml::to_string(&path.to_string_lossy())
                    .expect("yaml path")
                    .trim()
                    .to_owned()
            };
            fs::write(
                config.join("outputs.d/outputs.yaml"),
                format!(
                    "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
                    // Telltale creates this owner-only parent itself.
                    yaml(&runtime.join("private/outbox.sqlite")),
                    yaml(&log)
                ),
            )
            .expect("outputs config");
            config
        });
        Self {
            state: runtime.join("state.json"),
            log,
            root,
            sessions,
            config,
            temp,
        }
    }

    /// A watchable store directory that holds no session.
    fn without_sources(durable: bool) -> Self {
        let store = Self::new(durable);
        fs::remove_file(store.sessions.join("uc001-positive.jsonl")).expect("empty the store");
        store
    }

    /// `log` replaces the routine JSONL path (a `--history` pass needs its own).
    fn command_with_log(&self, args: &[&str], log: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .env_clear()
            .env("HOME", self.temp.path())
            .args(args)
            .args(["--allow-fixtures", "--install-inventory-disabled", "--root"])
            .arg(&self.root)
            .arg("--state-path")
            .arg(&self.state);
        match &self.config {
            Some(config) => command.arg("--config-dir").arg(config),
            None => command.arg("--no-local-config").arg("--log-path").arg(log),
        };
        command
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_with_log(args, &self.log)
    }

    fn run(mut command: Command) -> Value {
        let output = command.output().expect("run telltale scan");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("scan summary")
    }

    fn scan(&self, args: &[&str]) -> Value {
        Self::run(self.command(&[&["scan", "--once"][..], args].concat()))
    }

    fn append_message(&self, message: &str) {
        let mut session = fs::OpenOptions::new()
            .append(true)
            .open(self.sessions.join("uc001-positive.jsonl"))
            .expect("session fixture");
        writeln!(
            session,
            "{}",
            serde_json::json!({
                "type": "event_msg",
                "timestamp": "2026-04-03T00:00:03Z",
                "payload": {"type": "user_message", "message": message}
            })
        )
        .expect("append synthetic message");
    }

    fn events_in(log: &Path) -> Vec<Value> {
        fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("event json"))
            .collect()
    }

    fn events(&self) -> Vec<Value> {
        Self::events_in(&self.log)
    }

    /// Events appended to the routine log by `run`.
    fn appended(&self, run: impl FnOnce()) -> Vec<Value> {
        let before = self.events().len();
        run();
        self.events().split_off(before)
    }

    fn scan_appended(&self, args: &[&str]) -> Vec<Value> {
        self.appended(|| {
            self.scan(args);
        })
    }

    fn heartbeat(&self) -> Option<u64> {
        let state = fs::read_to_string(&self.state).ok()?;
        let at = state.split(HEALTH_HEARTBEAT_MARKER).nth(1)?;
        at.split('"').next()?.parse().ok()
    }

    /// Moves the recorded heartbeat to `unix_ms`, as if it was emitted then.
    fn set_heartbeat(&self, unix_ms: u64) {
        let current = format!(
            "{HEALTH_HEARTBEAT_MARKER}{}",
            self.heartbeat().expect("recorded heartbeat")
        );
        let state = fs::read_to_string(&self.state).expect("state");
        fs::write(
            &self.state,
            state.replace(&current, &format!("{HEALTH_HEARTBEAT_MARKER}{unix_ms}")),
        )
        .expect("rewrite state");
    }
}

fn assert_single_heartbeat(events: &[Value], context: &str) {
    assert_eq!(events.len(), 1, "{context}: {events:?}");
    let health = &events[0];
    assert_eq!(health["event_type"], "health", "{context}");
    assert_eq!(health["check_name"], "source_discovery", "{context}");
    assert_eq!(health["emitted_count"], 0, "{context}");
    assert!(
        event_schema_validator().is_valid(health),
        "{context}: heartbeat failed Event 3.0 schema validation"
    );
}

fn assert_only_observation_times_refreshed(before: &[u8], after: &[u8], started: u64, ended: u64) {
    let before: Value = serde_json::from_slice(before).expect("state before scan");
    let mut after: Value = serde_json::from_slice(after).expect("state after scan");
    let observations = after["source_observations"]
        .as_object_mut()
        .expect("source observations");
    assert!(
        !observations.is_empty(),
        "exercise the ordinary timestamp refresh"
    );
    for (key, observation) in observations {
        let previous = &before["source_observations"][key]["last_seen_unix_ms"];
        let refreshed = observation["last_seen_unix_ms"]
            .as_u64()
            .expect("timestamp");
        assert!(refreshed >= previous.as_u64().expect("previous timestamp"));
        assert!((started..=ended).contains(&refreshed));
        observation["last_seen_unix_ms"] = previous.clone();
    }
    assert_eq!(
        after, before,
        "only baseline observation timestamps may change"
    );
}

#[test]
fn scan_health_heartbeat_is_off_by_default_then_emits_once_per_elapsed_interval() {
    let store = HeartbeatStore::new(false);
    let first = store.scan_appended(&[]);
    assert!(first.iter().any(|event| event["event_type"] == "health"));
    assert_eq!(store.heartbeat(), None, "off-mode health creates no marker");

    // Off by default: a quiet rescan appends nothing and records no heartbeat.
    let log_before = fs::read(&store.log).expect("log");
    let state_before = fs::read(&store.state).expect("state");
    let started = unix_ms();
    let summary = store.scan(&[]);
    assert_eq!(fs::read(&store.log).expect("log"), log_before);
    assert_only_observation_times_refreshed(
        &state_before,
        &fs::read(&store.state).expect("state"),
        started,
        unix_ms(),
    );
    assert_eq!(store.heartbeat(), None);
    assert_eq!(
        summary["effective_configuration"]["settings"]["events.health_heartbeat_interval_seconds"],
        serde_json::json!({"value": 0, "default": 0, "origin": "default", "source": null})
    );

    // Enabling it with nothing recorded is due at once.
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    let before = unix_ms();
    let enabled = store.scan_appended(&interval);
    assert_single_heartbeat(&enabled, "first heartbeat");
    let recorded = store
        .heartbeat()
        .expect("heartbeat recorded in the state file");
    assert!(recorded >= before, "{recorded} < {before}");

    // None sooner than the interval, from the flag or the environment.
    assert!(store.scan_appended(&interval).is_empty());
    let mut from_environment = store.command(&["scan", "--once"]);
    from_environment.env("TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS", "3600");
    assert!(
        store
            .appended(|| {
                HeartbeatStore::run(from_environment);
            })
            .is_empty()
    );
    assert_eq!(store.heartbeat(), Some(recorded));

    // Exactly one heartbeat once the interval has elapsed, then none again.
    store.set_heartbeat(recorded - 3_600_000);
    let elapsed = store.scan_appended(&interval);
    assert_single_heartbeat(&elapsed, "elapsed interval");
    assert!(store.scan_appended(&interval).is_empty());

    // Exercise the one-second setting with an overdue synthetic marker, not a
    // wall-clock sleep. The emitted health then restarts the interval.
    let second = ["--health-heartbeat-interval-seconds", "1"];
    store.set_heartbeat(0);
    let elapsed = store.scan_appended(&second);
    assert_single_heartbeat(&elapsed, "one-second interval");
    // Verify the reset with the long interval, without requiring another
    // process to start and finish within one second on a loaded runner.
    assert!(store.scan_appended(&interval).is_empty());

    // An explicit 0 turns it off over the environment and leaves the marker.
    store.set_heartbeat(0);
    let state_before = fs::read(&store.state).expect("state");
    let started = unix_ms();
    let mut off = store.command(&["scan", "--once", "--health-heartbeat-interval-seconds", "0"]);
    off.env("TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS", "1");
    assert!(
        store
            .appended(|| {
                HeartbeatStore::run(off);
            })
            .is_empty()
    );
    assert_eq!(store.heartbeat(), Some(0));
    assert_only_observation_times_refreshed(
        &state_before,
        &fs::read(&store.state).expect("state"),
        started,
        unix_ms(),
    );
}

#[test]
fn scan_health_from_a_status_change_resets_the_heartbeat_interval() {
    let store = HeartbeatStore::new(false);
    let hour = ["--health-heartbeat-interval-seconds", "3600"];
    let minute = ["--health-heartbeat-interval-seconds", "60"];
    store.scan(&hour);
    // The last heartbeat is 100 seconds old: not due hourly, due per minute.
    store.set_heartbeat(unix_ms() - 100_000);

    // A new source emits health for the inventory change, not a heartbeat.
    fs::write(store.sessions.join("added.jsonl"), b"").expect("new source");
    let changed = store.scan_appended(&hour);
    let health = changed
        .iter()
        .filter(|event| event["event_type"] == "health")
        .count();
    assert_eq!(health, 1, "{changed:?}");
    assert!(
        !changed
            .iter()
            .any(|event| event["event_type"] == "operational_alert")
    );

    // That health restarted the interval: per minute is no longer due.
    assert!(store.scan_appended(&minute).is_empty());
    // Both health triggers at once still emit a single event.
    store.set_heartbeat(unix_ms() - 7_200_000);
    fs::remove_file(store.sessions.join("added.jsonl")).expect("remove source");
    let both = store.scan_appended(&hour);
    assert_single_heartbeat(&both, "inventory change and due heartbeat");

    // Health still emits for inventory changes while disabled, but does not
    // refresh a marker retained from an earlier enabled run.
    store.set_heartbeat(0);
    fs::write(store.sessions.join("added.jsonl"), b"").expect("new source while disabled");
    let disabled = store.scan_appended(&[]);
    assert_single_heartbeat(&disabled, "inventory health while heartbeat is off");
    assert_eq!(
        store.heartbeat(),
        Some(0),
        "off-mode health leaves old marker"
    );
    assert_single_heartbeat(
        &store.scan_appended(&hour),
        "old marker remains due on reenable",
    );
}

/// The inventory change each `health` event reports, in order.
fn health_inventory_changes(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .filter(|event| event["event_type"] == "health")
        .map(|event| {
            event["evidence"]
                .as_array()
                .and_then(|items| {
                    items
                        .iter()
                        .find(|item| item["field"] == "source_inventory_change")
                })
                .and_then(|item| item["redacted_value"].as_str())
                .expect("health inventory change")
        })
        .collect()
}

const EMPTY_BASELINE: &str = "baseline=true; added=0; removed=0; unchanged=0";

#[test]
fn scan_without_sources_writes_health_only_on_the_first_run_and_inventory_changes() {
    for durable in [false, true] {
        let store = HeartbeatStore::without_sources(durable);
        assert_eq!(
            health_inventory_changes(&store.scan_appended(&[])),
            [EMPTY_BASELINE]
        );
        for _ in 0..2 {
            assert_eq!(store.scan_appended(&[]), Vec::<Value>::new());
        }

        // The second pass brings the removed source back.
        let source = store.sessions.join("added.jsonl");
        for _ in 0..2 {
            fs::write(&source, b"").expect("add source");
            assert_eq!(
                health_inventory_changes(&store.scan_appended(&[])),
                ["baseline=false; added=1; removed=0; unchanged=0"]
            );
            fs::remove_file(&source).expect("remove source");
            assert_eq!(
                health_inventory_changes(&store.scan_appended(&[])),
                ["baseline=false; added=0; removed=1; unchanged=0"]
            );
            assert_eq!(store.scan_appended(&[]), Vec::<Value>::new());
        }
    }
}

#[test]
fn scan_without_sources_writes_the_heartbeat_only_when_due() {
    let store = HeartbeatStore::without_sources(false);
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    assert_eq!(
        health_inventory_changes(&store.scan_appended(&interval)),
        [EMPTY_BASELINE]
    );
    let recorded = store.heartbeat().expect("first health starts the interval");

    assert_eq!(store.scan_appended(&interval), Vec::<Value>::new());
    assert_eq!(store.heartbeat(), Some(recorded));

    store.set_heartbeat(recorded - 3_600_000);
    let due = store.scan_appended(&interval);
    assert_single_heartbeat(&due, "due heartbeat without sources");
    assert_eq!(
        health_inventory_changes(&due),
        ["baseline=false; added=0; removed=0; unchanged=0"]
    );
    assert_eq!(store.scan_appended(&interval), Vec::<Value>::new());
}

#[test]
fn watch_without_sources_writes_health_only_for_its_first_full_scan() {
    let _watch_guard = watch_process_guard();
    let store = HeartbeatStore::without_sources(false);
    let watch = WatchProcess::spawn(store.command(&[
        "watch",
        "--initial-scan",
        "--iterations",
        "1",
        "--debounce-ms",
        "100",
        "--min-scan-interval-ms",
        "0",
    ]));
    // Not a session file: it forces a full scan and leaves the inventory empty.
    fs::write(store.sessions.join("unindexed.txt"), b"synthetic").expect("unindexed file");
    let summaries = watch.wait_for_exit(Duration::from_secs(60));
    assert_eq!(summaries.len(), 2, "{summaries:?}");
    for summary in &summaries {
        assert_eq!(summary["source_discovery"]["basis"], "current_full_scan");
    }
    assert_eq!(health_inventory_changes(&store.events()), [EMPTY_BASELINE]);
}

#[test]
fn scan_dry_run_and_history_never_persist_heartbeat_state() {
    let store = HeartbeatStore::new(false);
    store.scan(&[]);
    let state_before = fs::read(&store.state).expect("state");
    let log_before = fs::read(&store.log).expect("log");
    let interval = ["--health-heartbeat-interval-seconds", "1"];

    let summary = store.scan(&[&["--dry-run"][..], &interval].concat());
    assert_eq!(summary["event_type"], "health");
    let history_log = store.temp.path().join("history.jsonl");
    HeartbeatStore::run(store.command_with_log(
        &[&["scan", "--once", "--history", "all"][..], &interval].concat(),
        &history_log,
    ));
    assert_eq!(fs::read(&store.state).expect("state"), state_before);
    assert_eq!(fs::read(&store.log).expect("log"), log_before);
    let history = HeartbeatStore::events_in(&history_log);
    assert!(!history.is_empty());
    assert!(
        !history.iter().any(|event| event["event_type"] == "health"),
        "a forensic history pass is not scanner liveness"
    );

    // Neither recorded a heartbeat, so the first routine scan is due.
    let routine = store.scan_appended(&interval);
    assert_single_heartbeat(&routine, "after dry-run and history");
}

#[test]
fn scan_heartbeat_is_recorded_only_after_its_required_jsonl_write() {
    let store = HeartbeatStore::new(false);
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    store.scan(&interval);
    let overdue = unix_ms() - 7_200_000;
    store.set_heartbeat(overdue);
    // A trailing partial record makes the canonical append fail closed.
    let mut log = fs::read(&store.log).expect("log");
    let complete = log.len();
    log.extend_from_slice(b"{\"partial\":");
    fs::write(&store.log, &log).expect("partial record");
    let output = store
        .command(&[&["scan", "--once"][..], &interval].concat())
        .output()
        .expect("run telltale scan");
    assert!(!output.status.success());
    assert_eq!(store.heartbeat(), Some(overdue), "no heartbeat was written");

    // After repair the heartbeat is still due and is emitted once.
    log.truncate(complete);
    fs::write(&store.log, &log).expect("repair log");
    let repaired = store.scan_appended(&interval);
    assert_single_heartbeat(&repaired, "after the failed write");
}

#[test]
fn scan_heartbeat_is_recorded_only_after_its_required_outbox_write() {
    let store = HeartbeatStore::new(true);
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    store.scan(&interval);
    let overdue = unix_ms() - 7_200_000;
    store.set_heartbeat(overdue);
    let state_before = fs::read(&store.state).expect("state");
    let outbox = store.log.parent().unwrap().join("private/outbox.sqlite");
    let connection = rusqlite::Connection::open(&outbox).expect("synthetic outbox");
    let position = || {
        connection
            .query_row(
                "SELECT (SELECT count(*) FROM events), byte_offset FROM ingest_cursor WHERE id = 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .expect("outbox count and cursor")
    };
    let before = position();
    // Fail the actual outbox insert, after canonical JSONL has been fsynced.
    // No production injection seam or invalid configuration is involved.
    connection
        .execute_batch(
            "CREATE TRIGGER synthetic_reject_heartbeat BEFORE INSERT ON events
             BEGIN SELECT RAISE(ABORT, 'synthetic heartbeat outbox write failure'); END;",
        )
        .expect("install synthetic write fault");
    let mut output = None;
    let retained = store.appended(|| {
        output = Some(
            store
                .command(&[&["scan", "--once"][..], &interval].concat())
                .output()
                .expect("run failing scan"),
        );
    });
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("insert event"),
        "{output:?}"
    );
    assert_single_heartbeat(&retained, "JSONL accepted before outbox failure");
    assert_eq!(
        position(),
        before,
        "failed insertion must not advance the cursor"
    );
    assert_eq!(fs::read(&store.state).expect("state"), state_before);
    assert_eq!(store.heartbeat(), Some(overdue));

    connection
        .execute_batch("DROP TRIGGER synthetic_reject_heartbeat")
        .expect("repair outbox");
    let repaired = store.scan_appended(&interval);
    assert_single_heartbeat(&repaired, "heartbeat remains due after outbox repair");
    assert!(store.heartbeat().expect("heartbeat") > overdue);
    let (count, offset) = position();
    assert_eq!(
        count,
        before.0 + 2,
        "recover the crash gap and admit the new health"
    );
    assert_eq!(
        offset as u64,
        fs::metadata(&store.log).expect("log metadata").len()
    );
    for health in retained.iter().chain(&repaired) {
        let payload: Vec<u8> = connection
            .query_row(
                "SELECT payload FROM events WHERE event_id = ?1",
                [health["event_id"].as_str().expect("event id")],
                |row| row.get(0),
            )
            .expect("health admitted to outbox");
        assert_eq!(serde_json::from_slice::<Value>(&payload).unwrap(), *health);
    }
    assert!(store.scan_appended(&interval).is_empty());
}

#[test]
fn heartbeat_deadline_widens_a_targeted_watch_change_after_rate_limit() {
    // This test sleeps for a minute. The harness starts tests in name order, so
    // the module and test names keep it ahead of most other watch tests and its
    // wait overlaps their work instead of ending the suite. It does not hold
    // `watch_process_guard` for the same reason: every other watch test would
    // wait behind it. Its margins are seconds wide and its store is its own.
    let store = HeartbeatStore::new(false);
    fs::write(store.sessions.join("unchanged.jsonl"), b"").expect("second known source");
    store.scan(&["--health-heartbeat-interval-seconds", "3600"]);
    // Keep the startup marker an hour from due, independent of launch latency.
    // After readiness, age the idle fixture's marker so the first targeted scan
    // returns a deadline 55 seconds from that edit through the normal scan path.
    // Its 20-second debounce finishes before due; the next change's 40-second
    // rate limit then crosses due. No production clock or scheduling seam.
    let log_before = fs::read(&store.log).expect("log");
    let before = store.events().len();
    let mut watch = WatchProcess::spawn(store.command(&[
        "watch",
        "--iterations",
        "2",
        "--health-heartbeat-interval-seconds",
        "3600",
        "--debounce-ms",
        "20000",
        "--min-scan-interval-ms",
        "40000",
    ]));
    assert!(
        watch.ready.contains("liveness heartbeats"),
        "{}",
        watch.ready
    );
    let due = unix_ms() + 55_000;
    let recorded = due - 3_600_000;
    store.set_heartbeat(recorded);
    let first_changed = Instant::now();
    store.append_message("synthetic targeted change before heartbeat deadline");
    let targeted = watch.next_summary(Duration::from_secs(40));
    assert!(
        unix_ms() + 25_000 < due,
        "first scan must finish well before due"
    );
    assert_eq!(
        targeted["source_discovery"]["basis"],
        "watch_source_index_snapshot"
    );
    assert_eq!(targeted["source_processing"]["selected_source_count"], 1);
    assert_eq!(
        fs::read(&store.log).expect("log"),
        log_before,
        "no early heartbeat"
    );
    assert_eq!(store.heartbeat(), Some(recorded));

    store.append_message("synthetic pending change before heartbeat deadline");
    assert!(unix_ms() + 25_000 < due, "second change must precede due");
    let widened = watch.next_summary(Duration::from_secs(60));
    let completed = unix_ms();
    // Anchor at the write, not receipt of stdout: reader scheduling cannot
    // shorten the observed 20-second debounce plus 40-second rate limit.
    assert!(first_changed.elapsed() >= Duration::from_secs(60));
    assert!(completed >= due, "rate limit must cross the deadline");
    // An idle heartbeat could not finish until due + the 20-second debounce.
    // Finishing earlier proves a change started coalescing before the deadline,
    // rather than merely hoping the filesystem notification arrived in time.
    assert!(
        completed < due + 20_000,
        "change was not admitted before the deadline"
    );
    assert_eq!(widened["source_discovery"]["basis"], "current_full_scan");
    assert_eq!(widened["source_processing"]["selected_source_count"], 2);
    assert!(
        widened["source_processing"]["parsed_record_count"].as_u64()
            > targeted["source_processing"]["parsed_record_count"].as_u64()
    );
    let summaries = watch.wait_for_exit(Duration::from_secs(5));
    assert_eq!(summaries, vec![targeted, widened]);
    assert_single_heartbeat(&store.events()[before..], "widened pending change");
    assert!(store.heartbeat().expect("heartbeat") >= due);
}

#[test]
fn watch_initial_scan_with_due_heartbeat_stays_uncounted_until_a_later_trigger() {
    let _watch_guard = watch_process_guard();
    let store = HeartbeatStore::new(false);
    store.scan(&["--health-heartbeat-interval-seconds", "3600"]);
    store.set_heartbeat(0);
    let before = store.events().len();
    let mut watch = WatchProcess::spawn(store.command(&[
        "watch",
        "--initial-scan",
        "--iterations",
        "1",
        "--health-heartbeat-interval-seconds",
        "3600",
        "--debounce-ms",
        "100",
        "--min-scan-interval-ms",
        "0",
    ]));
    assert!(
        watch.ready.contains("initial scan complete"),
        "{}",
        watch.ready
    );
    assert!(
        watch.ready.contains("liveness heartbeats"),
        "{}",
        watch.ready
    );
    let initial = watch.next_summary(Duration::from_secs(5));
    assert_eq!(initial["source_discovery"]["basis"], "current_full_scan");
    assert_single_heartbeat(
        &store.events()[before..],
        "initial scan coalesces heartbeat",
    );
    assert!(store.heartbeat().expect("heartbeat") > 0);
    assert!(matches!(
        watch.summaries.recv_timeout(Duration::from_millis(250)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    assert!(
        watch.child.try_wait().expect("poll watch").is_none(),
        "initial scan consumed the iteration"
    );

    store.append_message("synthetic change after initial heartbeat readiness");
    let summaries = watch.wait_for_exit(Duration::from_secs(10));
    assert_eq!(summaries.len(), 2, "{summaries:?}");
    assert_eq!(summaries[0], initial);
    assert_eq!(
        summaries[1]["source_discovery"]["basis"],
        "watch_source_index_snapshot"
    );
    assert_single_heartbeat(&store.events()[before..], "no second heartbeat before due");
}

/// The heartbeat belongs to its due time, not to the next full scan: a change
/// outside the source index forces a full scan, which must leave it alone.
#[test]
fn watch_full_scan_for_a_change_before_the_heartbeat_is_due_writes_nothing() {
    let _watch_guard = watch_process_guard();
    let store = HeartbeatStore::new(false);
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    store.scan(&interval);
    let state_before = fs::read(&store.state).expect("state");
    let log_before = fs::read(&store.log).expect("log");
    let watch = WatchProcess::spawn(
        store.command(
            &[
                &[
                    "watch",
                    "--iterations",
                    "1",
                    "--debounce-ms",
                    "100",
                    "--min-scan-interval-ms",
                    "0",
                ][..],
                &interval,
            ]
            .concat(),
        ),
    );
    // Not a session file, so the source inventory stays the same.
    fs::write(store.sessions.join("unindexed.txt"), b"synthetic").expect("unindexed file");
    let summaries = watch.wait_for_exit(Duration::from_secs(60));
    assert_eq!(summaries.len(), 1, "{summaries:?}");
    assert_eq!(
        summaries[0]["source_discovery"]["basis"],
        "current_full_scan"
    );
    assert_eq!(fs::read(&store.state).expect("state"), state_before);
    assert_eq!(fs::read(&store.log).expect("log"), log_before);
}

/// Windows may report a change only once the cached write reaches the disk, so
/// a watch there can spend a scan on a change made before it started. That scan
/// is not a heartbeat scan and must not write; elsewhere it must not happen.
#[test]
fn idle_watch_heartbeat_runs_one_full_scan_when_due_and_writes_nothing_before() {
    let _watch_guard = watch_process_guard();
    // Durable delivery adds the one-second idle delivery wakeups. Windows has
    // no durable storage, so there it covers the plain JSONL path.
    let store = HeartbeatStore::new(!cfg!(windows));
    let interval = ["--health-heartbeat-interval-seconds", "3600"];
    store.scan(&interval);
    let watch = |extra: &[&str]| {
        store.command(
            &[
                &[
                    "watch",
                    "--debounce-ms",
                    "100",
                    "--min-scan-interval-ms",
                    "0",
                ][..],
                extra,
            ]
            .concat(),
        )
    };

    // Not due: idle watch neither scans nor writes state across its wakeups.
    let state_before = fs::read(&store.state).expect("state");
    let log_before = fs::read(&store.log).expect("log");
    let once = [&["--iterations", "1"][..], &interval].concat();
    let quiet = WatchProcess::spawn(watch(&once));
    thread::sleep(Duration::from_millis(2_500));
    let early = quiet.kill();
    assert!(early.is_empty() || cfg!(windows), "{early:?}");
    assert_eq!(fs::read(&store.state).expect("state"), state_before);
    assert_eq!(fs::read(&store.log).expect("log"), log_before);

    // Due two seconds after startup: the idle loop wakes for one full scan,
    // which emits the heartbeat and spends the single iteration.
    let due = unix_ms() + 2_000;
    let aged = due - 3_600_000;
    store.set_heartbeat(aged);
    let heartbeat = store.appended(|| {
        let summaries = loop {
            let spawned = unix_ms();
            let summaries =
                WatchProcess::spawn(watch(&once)).wait_for_exit(Duration::from_secs(60));
            assert_eq!(summaries.len(), 1, "{summaries:?}");
            if store.heartbeat() != Some(aged) {
                break summaries;
            }
            assert!(
                cfg!(windows) && spawned < due,
                "idle watch scanned without a due heartbeat: {summaries:?}"
            );
        };
        assert_eq!(
            summaries[0]["source_discovery"]["basis"],
            "current_full_scan"
        );
    });
    assert_single_heartbeat(&heartbeat, "idle watch heartbeat");
    // The marker is the heartbeat scan's time on the clock that decides when it
    // is due, so neither launch latency nor another scan can move this bound.
    let recorded = store.heartbeat().expect("heartbeat");
    assert!(
        recorded >= due,
        "heartbeat scan ran {} ms early",
        due - recorded
    );

    // Dry-run: due at startup, then a full interval between heartbeat scans,
    // and nothing persists.
    store.set_heartbeat(0);
    let state_before = fs::read(&store.state).expect("state");
    let log_before = fs::read(&store.log).expect("log");
    // The extra Windows scan leaves a whole interval to wait even if a late
    // change notification spends one.
    let scans = if cfg!(windows) { 3 } else { 2 };
    let started = Instant::now();
    let summaries = WatchProcess::spawn(watch(&[
        "--dry-run",
        "--iterations",
        &scans.to_string(),
        "--health-heartbeat-interval-seconds",
        "1",
    ]))
    .wait_for_exit(Duration::from_secs(60));
    assert_eq!(summaries.len(), scans, "{summaries:?}");
    assert!(started.elapsed() >= Duration::from_secs(1), "no tight loop");
    assert_eq!(fs::read(&store.state).expect("state"), state_before);
    assert_eq!(fs::read(&store.log).expect("log"), log_before);
}
