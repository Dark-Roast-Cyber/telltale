//! Retired and partial store formats.

use super::*;

/// Detection rule IDs in a log, one sorted entry per detection, sorted.
fn detection_rule_ids(log: &Path) -> Vec<String> {
    let mut detections = log_events(log)
        .into_iter()
        .filter(|event| event["event_type"] == "detection")
        .map(|event| {
            let mut ids = event["rule_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            ids.sort();
            ids.join(",")
        })
        .collect::<Vec<_>>();
    detections.sort();
    detections
}

/// Whether scanner state holds the open (client, format) episode.
fn unsupported_format_episode_open(state: &Path, client: &str, format: &str) -> bool {
    use sha2::{Digest, Sha256};
    let key = hex::encode(Sha256::digest(
        format!("telltale:unsupported_harness_format:{client}:{format}").as_bytes(),
    ));
    let state: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
    state["seen_detection_fingerprints"]
        .as_array()
        .unwrap()
        .contains(&Value::String(key))
}

fn unsupported_format_alert_count(log: &Path) -> usize {
    log_events(log)
        .iter()
        .filter(|event| {
            event["event_type"] == "operational_alert"
                && event["evidence"][0]["redacted_value"] == "unsupported_harness_format"
        })
        .count()
}

/// An older OpenCode store beside another client's sources is reported as an
/// unsupported harness format and nothing else changes: the other sources
/// produce the same detections as without it, the exit status stays 0 under
/// `--fail-on-source-errors`, and no `scanner_error` is written. The episode
/// alerts once, across restarts and a `--client` scan that did not look at
/// OpenCode; state written before the format was seen loads unchanged. No
/// path, home directory or secret-looking path component reaches the summary,
/// diagnostics, events or `telltale status`.
#[test]
fn an_older_opencode_store_leaves_other_clients_and_the_exit_status_unchanged() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let sessions = home.join(".codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::write(sessions.join("rollout-synthetic.jsonl"), UC001_POSITIVE).unwrap();
    let secret = "ghp_SYNTHETICretiredFormatMarker0123456789abcd";
    let database = home.join(".local/share").join(secret).join("opencode.db");
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute_batch(
            "CREATE TABLE message (id TEXT, session_id TEXT, data TEXT);
             CREATE TABLE part (id TEXT, message_id TEXT, session_id TEXT, time_updated INTEGER, data TEXT);
             INSERT INTO part VALUES ('p', 'm', 's', 1, '{\"text\":\"PRIVATE-ROW-MARKER\"}');",
        )
        .unwrap();
    let mut outputs = Vec::new();
    let mut scan = |work: &Path, store: bool, extra: &[&str]| {
        fs::create_dir_all(work).unwrap();
        let mut command = isolated_session_store_command(&home, work, "scan");
        if store {
            command.env("OPENCODE_DB", &database);
        }
        let output = command
            .arg("--fail-on-source-errors")
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        outputs.push(output);
        summary
    };

    let baseline = root.join("baseline");
    let without = scan(&baseline, false, &[]);
    assert_eq!(
        without["source_processing"]["unsupported_formats"]["count"],
        0
    );
    let work = root.join("work");
    let with = scan(&work, true, &[]);
    let processing = &with["source_processing"];
    assert_eq!(processing["unsupported_formats"]["count"], 1, "{with}");
    assert_eq!(processing["parse_error_source_count"], 0, "{with}");
    assert_eq!(
        processing["parse_success_source_count"],
        without["source_processing"]["parse_success_source_count"]
    );
    assert_eq!(processing["failures"], serde_json::json!([]));
    let (baseline_log, log) = (baseline.join("events.jsonl"), work.join("events.jsonl"));
    assert!(!detection_rule_ids(&baseline_log).is_empty());
    assert_eq!(detection_rule_ids(&log), detection_rule_ids(&baseline_log));
    assert_eq!(unsupported_format_alert_count(&log), 1);

    // A scan that did not look at OpenCode keeps the episode; restarts stay
    // quiet while the store is present.
    let codex_only = scan(&work, true, &["--client", "codex"]);
    assert_eq!(
        codex_only["source_processing"]["unsupported_formats"]["count"],
        0
    );
    let state_path = work.join("state.json");
    assert!(unsupported_format_episode_open(
        &state_path,
        "opencode",
        "opencode_message_part"
    ));
    // The scan back to every client changes the inventory, so its health
    // event is followed by the alert again; the next quiet scan adds nothing.
    scan(&work, true, &[]);
    let alerts = unsupported_format_alert_count(&log);
    scan(&work, true, &[]);
    assert_eq!(unsupported_format_alert_count(&log), alerts);

    // State written before any unsupported format was seen loads and alerts.
    let earlier = root.join("earlier");
    scan(&earlier, false, &[]);
    scan(&earlier, true, &[]);
    scan(&earlier, true, &[]);
    assert_eq!(
        unsupported_format_alert_count(&earlier.join("events.jsonl")),
        1
    );
    assert!(unsupported_format_episode_open(
        &earlier.join("state.json"),
        "opencode",
        "opencode_message_part"
    ));

    // Status reports the alert until the next health record.
    let status = scan_status(&earlier.join("events.jsonl"), &earlier.join("state.json"));
    let status_text = status.to_string();
    assert!(
        status["attention_reasons"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("unsupported_harness_format")),
        "{status}"
    );

    let mut rendered = vec![status_text];
    for log in [&log, &earlier.join("events.jsonl")] {
        rendered.push(fs::read_to_string(log).unwrap());
        for event in log_events(log) {
            assert!(event_schema_validator().is_valid(&event), "{event}");
            assert_ne!(event["event_type"], "scanner_error", "{event}");
        }
    }
    for output in &outputs {
        rendered.push(String::from_utf8_lossy(&output.stdout).into_owned());
        rendered.push(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let home_text = home.to_string_lossy().into_owned();
    for (index, text) in rendered.iter().enumerate() {
        for marker in [secret, home_text.as_str(), "PRIVATE-ROW-MARKER"] {
            assert!(
                !text.contains(marker),
                "output {index} names a private marker"
            );
        }
    }
}

/// An episode survives scans that did not see every source of its client: an
/// OpenCode one truncated by `--max-sources`, and a Copilot one that deferred
/// the Copilot session over `scan.max_source_bytes` (admission defers JSONL
/// sessions only). The older store leaves baselines unchanged, and a
/// real failure of another source still fails a strict scan beside it.
#[test]
fn an_unsupported_format_episode_survives_scans_that_did_not_see_every_source() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let sessions = home.join(".codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let codex = sessions.join("rollout-synthetic.jsonl");
    fs::write(&codex, UC001_POSITIVE).unwrap();
    let database = root.join("store/opencode.db");
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute_batch(
            "CREATE TABLE message (id TEXT, session_id TEXT, data TEXT);
             CREATE TABLE part (id TEXT, session_id TEXT, data TEXT);",
        )
        .unwrap();
    // A Copilot session (JSONL, so admission can defer it) beside an older
    // Copilot process log under a project root.
    let copilot = home.join(".copilot/session-state/10000000-0000-4000-8000-000000000001");
    fs::create_dir_all(&copilot).unwrap();
    fs::write(
        copilot.join("events.jsonl"),
        include_str!(
            "../../fixtures/session_stores/copilot/session-state/10000000-0000-4000-8000-000000000001/events.jsonl"
        ),
    )
    .unwrap();
    let logs = home.join("github/repo/logs/copilot");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("process-1.log"), "synthetic\n").unwrap();
    let config = root.join("config");
    let scan = |work: &Path, store: bool, extra: &[&str], max_source_bytes: Option<u64>| {
        fs::create_dir_all(work).unwrap();
        let mut command = isolated_session_store_command(&home, work, "scan");
        if let Some(bytes) = max_source_bytes {
            // The admission limit is a settings-file choice only.
            admission_settings(&config, Some(bytes));
            command = Command::new(env!("CARGO_BIN_EXE_telltale"));
            command
                .env_clear()
                .current_dir(work)
                .env("HOME", &home)
                .args(["scan", "--once", "--install-inventory-disabled"])
                .arg("--config-dir")
                .arg(&config)
                .arg("--state-path")
                .arg(work.join("state.json"))
                .arg("--log-path")
                .arg(work.join("events.jsonl"));
        }
        if store {
            command.env("OPENCODE_DB", &database);
        }
        let output = command
            .args(["--emit-activity", "--fail-on-source-errors"])
            .args(extra)
            .output()
            .unwrap();
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), summary)
    };
    let state = |work: &Path| -> Value {
        serde_json::from_slice(&fs::read(work.join("state.json")).unwrap()).unwrap()
    };

    let baseline = root.join("baseline");
    assert_eq!(scan(&baseline, false, &[], None).0, Some(0));
    let work = root.join("work");
    let (code, first) = scan(&work, true, &[], None);
    assert_eq!(code, Some(0), "{first}");
    assert_eq!(
        first["source_processing"]["unsupported_formats"]["count"],
        2
    );
    for key in ["baseline_snapshots", "baseline_source_contributions"] {
        assert_eq!(state(&work)[key], state(&baseline)[key], "{key}");
    }
    let log = work.join("events.jsonl");
    assert_eq!(unsupported_format_alert_count(&log), 2);
    let open = || {
        unsupported_format_episode_open(
            &work.join("state.json"),
            "opencode",
            "opencode_message_part",
        )
    };
    let copilot_open = || {
        unsupported_format_episode_open(&work.join("state.json"), "copilot", "copilot_process_log")
    };
    assert!(open() && copilot_open());

    // Codex sorts first, so one source leaves the store unselected; the
    // Copilot artifact is no selected source and is still reported.
    let (code, truncated) = scan(&work, true, &["--max-sources", "1"], None);
    assert_eq!(code, Some(0));
    assert_eq!(
        truncated["source_processing"]["unsupported_formats"]["details"][0]["format"],
        "copilot_process_log",
        "{truncated}"
    );
    assert_eq!(
        truncated["source_processing"]["unsupported_formats"]["count"],
        1
    );
    assert!(open(), "a truncated scan keeps the episode");
    // Admission defers JSONL sessions only: the Copilot session is deferred
    // while its process log is gone, so the Copilot episode stays open.
    fs::rename(logs.join("process-1.log"), root.join("parked.log")).unwrap();
    let (code, deferred) = scan(&work, true, &[], Some(1));
    assert_eq!(code, Some(0), "{deferred}");
    assert_eq!(
        deferred["source_processing"]["admission"]["deferred_source_count"], 2,
        "{deferred}"
    );
    assert_eq!(
        deferred["source_processing"]["unsupported_formats"]["count"],
        1
    );
    assert!(
        copilot_open(),
        "a scan that deferred a Copilot source keeps the episode"
    );
    fs::rename(root.join("parked.log"), logs.join("process-1.log")).unwrap();

    // A real failure beside the older store still fails a strict scan.
    fs::write(sessions.join("rollout-malformed.jsonl"), MALFORMED_SOURCE).unwrap();
    let (code, failed) = scan(&work, true, &[], None);
    assert_eq!(code, Some(3), "{failed}");
    let processing = &failed["source_processing"];
    assert_eq!(processing["unsupported_formats"]["count"], 2);
    assert_eq!(processing["parse_error_source_count"], 1);
    assert_eq!(processing["failures"].as_array().unwrap().len(), 1);
    assert!(open() && copilot_open());
}

/// A Copilot process log under an approved project root is an older artifact,
/// recognized by name and never opened: it is reported beside a current
/// `copilot.session_events` store, which still scans, and never fails the
/// scan. Each episode alerts once; a `--client` scan of another client
/// neither reports nor ends it, a full scan without the log ends it, and the
/// log returning alerts again. No path reaches the output.
#[test]
fn copilot_process_logs_under_project_roots_are_reported_and_never_read() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    let session = home.join(".copilot/session-state/10000000-0000-4000-8000-000000000001");
    fs::create_dir_all(&session).unwrap();
    fs::write(
        session.join("events.jsonl"),
        include_str!(
            "../../fixtures/session_stores/copilot/session-state/10000000-0000-4000-8000-000000000001/events.jsonl"
        ),
    )
    .unwrap();
    let logs = home.join("github/PRIVATE-REPO-MARKER/logs/copilot");
    fs::create_dir_all(&logs).unwrap();
    let log = logs.join("process-1.log");
    let mut outputs = Vec::new();
    let mut scan = |extra: &[&str]| {
        let output = isolated_session_store_command(&home, &work, "scan")
            // Has the session read although it is unchanged.
            .args(["--fail-on-source-errors", "--rebuild-baselines"])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        outputs.push(output);
        (summary, stderr)
    };
    let events = work.join("events.jsonl");
    let alerts = || unsupported_format_alert_count(&events);

    let (absent, _) = scan(&[]);
    assert_eq!(
        absent["source_processing"]["unsupported_formats"],
        serde_json::json!({"count": 0, "details": [], "truncated": false})
    );
    let parsed = absent["source_processing"]["parse_success_source_count"].clone();
    assert_eq!(parsed, 1, "{absent}");

    fs::write(&log, "PRIVATE-LOG-CONTENT-MARKER\n").unwrap();
    // Unreadable where the platform allows it: only metadata is used.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let (present, stderr) = scan(&[]);
    let processing = &present["source_processing"];
    assert_eq!(processing["unsupported_formats"]["count"], 1, "{present}");
    let detail = &processing["unsupported_formats"]["details"][0];
    assert_eq!(detail["client"], "copilot");
    assert_eq!(detail["format"], "copilot_process_log");
    assert!(detail["last_modified_at"].is_string(), "{present}");
    assert_eq!(processing["parse_success_source_count"], parsed);
    assert_eq!(processing["parse_error_source_count"], 0);
    assert_eq!(processing["failures"], serde_json::json!([]));
    // An artifact is not a selected source: coverage is unchanged, and the
    // warning alone reports it.
    assert_eq!(
        processing["selected_source_coverage"],
        absent["source_processing"]["selected_source_coverage"]
    );
    assert_eq!(
        warning_codes(&present)
            .into_iter()
            .filter(|code| code != "unsupported_harness_format")
            .collect::<Vec<_>>(),
        warning_codes(&absent)
    );
    assert!(warning_codes(&present).contains(&"unsupported_harness_format".to_owned()));
    assert_eq!(alerts(), 1);
    assert!(
        stderr.contains("GitHub Copilot: older process log artifact (logs/copilot), not read; current sessions are read from session-state; last modified "),
        "{stderr}"
    );

    let state = work.join("state.json");
    let open = || unsupported_format_episode_open(&state, "copilot", "copilot_process_log");
    scan(&[]);
    assert_eq!(alerts(), 1, "a latched episode is quiet");
    let (other, _) = scan(&["--client", "codex"]);
    assert_eq!(
        other["source_processing"]["unsupported_formats"]["count"],
        0
    );
    assert!(open(), "a scan of another client keeps the episode");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::remove_file(&log).unwrap();
    scan(&[]);
    assert!(!open(), "a full scan without the log ends the episode");
    fs::write(&log, "PRIVATE-LOG-CONTENT-MARKER\n").unwrap();
    let before = alerts();
    scan(&[]);
    assert_eq!(alerts(), before + 1, "a returning log starts a new episode");
    assert!(open());

    let mut rendered = vec![fs::read_to_string(&events).unwrap()];
    for event in log_events(&events) {
        assert!(event_schema_validator().is_valid(&event), "{event}");
        assert_ne!(event["event_type"], "scanner_error", "{event}");
    }
    for output in &outputs {
        rendered.push(String::from_utf8_lossy(&output.stdout).into_owned());
        rendered.push(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let home_text = home.to_string_lossy().into_owned();
    for text in &rendered {
        for marker in [
            "PRIVATE-REPO-MARKER",
            "PRIVATE-LOG-CONTENT-MARKER",
            home_text.as_str(),
        ] {
            assert!(!text.contains(marker), "an output names a private marker");
        }
    }
}

/// The artifact search stops at its cap: the summary reports `truncated`
/// with the count it reached, the alert says so, and work stays bounded
/// however many logs a project holds.
#[test]
fn copilot_process_log_search_is_bounded_and_reports_truncation() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    let logs = home.join("github/repo/logs/copilot");
    fs::create_dir_all(&logs).unwrap();
    for index in 0..70 {
        fs::write(logs.join(format!("process-{index}.log")), "synthetic\n").unwrap();
    }
    let output = isolated_session_store_command(&home, &work, "scan")
        .arg("--fail-on-source-errors")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    let unsupported = &summary["source_processing"]["unsupported_formats"];
    assert_eq!(unsupported["count"], 64, "{summary}");
    assert_eq!(unsupported["truncated"], true, "{summary}");
    assert_eq!(unsupported["details"].as_array().unwrap().len(), 64);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("; at least 64 artifacts; newest examined last modified "),
        "{stderr}"
    );
    let alerts = log_events(&work.join("events.jsonl"))
        .into_iter()
        .filter(|event| event["evidence"][0]["redacted_value"] == "unsupported_harness_format")
        .map(|event| {
            event["evidence"][2]["redacted_value"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].starts_with("client=copilot; format=copilot_process_log; artifact_count=64; truncated=true; newest_last_modified_at="),
        "{}",
        alerts[0]
    );
}

/// Under watch, one write to an older OpenCode store or to a partial v2
/// schema leads to a bounded number of scans, and then watch settles. The
/// older store is reported as an unsupported format on every scan, with one
/// alert and no `scanner_error`; the partial schema fails each scan as
/// `unsupported_source_schema` with one `scanner_error` each.
#[test]
fn opencode_watch_settles_on_older_and_partial_stores() {
    let older = "CREATE TABLE message (id TEXT, session_id TEXT, data TEXT);
        CREATE TABLE part (id TEXT, message_id TEXT, session_id TEXT, time_updated INTEGER, data TEXT);";
    let partial = "CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT,
        seq INTEGER, time_updated INTEGER, data TEXT);";
    let mut scans = Vec::new();
    for (schema, write) in [
        (older, "INSERT INTO message VALUES ('m', 's', '{}')"),
        (
            partial,
            "INSERT INTO session_message VALUES ('m', 's', 'user', 1, 1, '{}')",
        ),
    ] {
        let temp = tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let (home, work, store) = (root.join("home"), root.join("work"), root.join("store"));
        for directory in [&home, &work, &store] {
            fs::create_dir_all(directory).unwrap();
        }
        let database = store.join("opencode.db");
        let writer = rusqlite::Connection::open(&database).unwrap();
        writer
            .execute_batch(&format!("PRAGMA journal_mode=WAL; {schema}"))
            .unwrap();
        let mut command = relocated_opencode_command(&home, &work, "watch");
        command
            .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
            .env("OPENCODE_DB", &database)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let reader = thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                if let Ok(summary) = serde_json::from_str::<Value>(&line.unwrap()) {
                    let _ = send.send(summary);
                }
            }
        });
        let (ready, stderr_lines) = watch_ready_line(&mut child);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ready
                .recv_timeout(Duration::from_secs(60))
                .expect("watch must report readiness");
            #[cfg(target_os = "linux")]
            wait_for_watch_ready(&mut child, &store);
            // SQLite writes a commit to the WAL, which watch is told of, before it
            // publishes it. Scans woken in between look again later, more or fewer
            // of them as the writer gets on. So watch scans once all of it is there.
            let lock = watch_busy_lock::hold(&work.join("state.json"));
            writer.execute_batch(write).unwrap();
            thread::sleep(Duration::from_secs(1));
            drop(lock);
            let mut summaries = vec![
                receive
                    .recv_timeout(Duration::from_secs(30))
                    .expect("a write must trigger a scan"),
            ];
            // Outlast every SQLite re-check window (the last is 10 s).
            while let Ok(summary) = receive.recv_timeout(Duration::from_secs(12)) {
                summaries.push(summary);
                assert!(summaries.len() <= 3, "watch kept rescanning: {summaries:?}");
            }
            let older = schema == older;
            for summary in &summaries {
                let processing = &summary["source_processing"];
                if older {
                    assert_eq!(processing["parse_error_source_count"], 0, "{summary}");
                    assert_eq!(processing["failures"], serde_json::json!([]), "{summary}");
                    assert_eq!(processing["unsupported_formats"]["count"], 1, "{summary}");
                } else {
                    assert_eq!(processing["parse_error_source_count"], 1, "{summary}");
                    assert_eq!(
                        processing["failures"][0]["acquisition_code"], "unsupported_source_schema",
                        "{summary}"
                    );
                    assert_eq!(processing["unsupported_formats"]["count"], 0, "{summary}");
                }
            }
            assert!(child.try_wait().unwrap().is_none());
            let log = work.join("events.jsonl");
            let errors = log_events(&log)
                .iter()
                .filter(|event| event["event_type"] == "scanner_error")
                .count();
            if older {
                assert_eq!(errors, 0);
                assert_eq!(unsupported_format_alert_count(&log), 1);
            } else {
                assert_eq!(errors, summaries.len());
                assert_eq!(unsupported_format_alert_count(&log), 0);
            }
            summaries.len()
        }));
        if child.try_wait().unwrap().is_none() {
            let _ = child.kill();
        }
        let status = child.wait().unwrap();
        reader.join().unwrap();
        let stderr = stderr_lines.join().unwrap().join("\n");
        match result {
            Ok(count) => scans.push(count),
            Err(panic) => {
                eprintln!("watch status: {status:?}; stderr: {stderr}");
                std::panic::resume_unwind(panic);
            }
        }
    }
    assert_eq!(scans[0], scans[1]);
}
