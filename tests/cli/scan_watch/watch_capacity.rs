//! Durable outbox capacity saturation, restart and recovery (run explicitly).

use super::*;

#[test]
#[ignore = "real-process durable pending count saturation/restart/recovery; run explicitly"]
fn watch_synthetic_durable_count_capacity_recovery() {
    watch_synthetic_durable_capacity_case(false, sustained_process::ResponseMode::Prompt);
}

#[test]
#[ignore = "real-process durable pending byte saturation/restart/recovery; run explicitly"]
fn watch_synthetic_durable_byte_capacity_recovery() {
    watch_synthetic_durable_capacity_case(true, sustained_process::ResponseMode::Prompt);
}

#[test]
#[ignore = "slow-success count capacity restart/recovery; run explicitly"]
fn watch_synthetic_durable_slow_count_capacity_recovery() {
    watch_synthetic_durable_capacity_case(false, sustained_process::ResponseMode::Delayed);
}

#[test]
#[ignore = "configured timeout byte capacity restart/recovery; run explicitly"]
fn watch_synthetic_durable_timeout_byte_capacity_recovery() {
    watch_synthetic_durable_capacity_case(true, sustained_process::ResponseMode::Timeout);
}

fn watch_synthetic_durable_capacity_case(byte_limit: bool, mode: sustained_process::ResponseMode) {
    let _guard = watch_process_guard();
    sustained_process::report_directory();
    // A failed first attempt appends a sink-delivery alert. Admission checks
    // the alert against capacity, but it is never queued for the failed sink.
    // The byte case budgets headroom for that alert, not for a second
    // fixed-size detection. Count headroom for one alert would also admit a
    // second detection, so the count case fills with one pending detection
    // and the alert is refused after the source batch and state commit.
    // Terminal history is not part of either cap.
    let (count_cap, byte_cap, dimension) = if byte_limit {
        (16, 8192, "pending_bytes")
    } else {
        (1, 1048576, "pending_events")
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("stores");
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let first = sessions.join("first.jsonl");
    let rejected = sessions.join("rejected.jsonl");
    for path in [&first, &rejected] {
        fs::write(path, b"").unwrap();
    }
    let phases = [
        sustained_process::workload_positive(0),
        sustained_process::workload_positive(1),
    ];
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    let outbox = temp.path().join("private/outbox.sqlite");
    let config = temp.path().join("config");
    fs::create_dir_all(config.join("outputs.d")).unwrap();
    let receiver = sustained_process::Receiver::new(mode);
    let timeout_ms = mode.timeout_ms();
    let outputs = format!(
        "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\n  max_pending_events: {count_cap}\n  max_pending_bytes: {byte_cap}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n  - name: remote\n    type: splunk_hec\n    endpoint: http://{}\n    token: synthetic-capacity-token\n    timeout_ms: {timeout_ms}\n    retry: {{ max_attempts: 100, base_delay_ms: 30000 }}\n",
        outbox.display(),
        log.display(),
        receiver.address
    );
    let outputs_path = config.join("outputs.d/outputs.yaml");
    fs::write(&outputs_path, &outputs).unwrap();
    let binary_hash = hex::encode(sha2::Sha256::digest(
        fs::read(env!("CARGO_BIN_EXE_telltale")).unwrap(),
    ));
    let spawn = |name: &str| {
        assert_eq!(fs::read_to_string(&outputs_path).unwrap(), outputs);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(
                fs::read(env!("CARGO_BIN_EXE_telltale")).unwrap()
            )),
            binary_hash
        );
        let mut command = sustained_process::command(temp.path(), &root, &state);
        command.arg("--config-dir").arg(&config);
        let mut process = sustained_process::Process::watch(&mut command, temp.path(), name);
        process.ready(&sessions);
        process
    };
    let mut measurements = workload::Measurements::new(match mode {
        sustained_process::ResponseMode::Delayed => "durable-real-process-slow-count-capacity",
        sustained_process::ResponseMode::Timeout => "durable-real-process-timeout-byte-capacity",
        sustained_process::ResponseMode::Prompt if byte_limit => {
            "durable-real-process-byte-capacity"
        }
        sustained_process::ResponseMode::Prompt => "durable-real-process-count-capacity",
    });
    let mut process = spawn("fill");
    process.before_write();
    let started = Instant::now();
    fs::write(&first, &phases[0]).unwrap();
    let fill_pid = process.id();
    let (summary, admitted_latency, running, alert_refusal) = if byte_limit {
        let summary = process.health(started + Duration::from_secs(20));
        let latency = started.elapsed();
        // Staying alive proves the alert fit the budgeted headroom.
        process.quiet();
        (summary, latency, Some(process), None)
    } else {
        let (summary, error) = process.exited_after_commit(started + Duration::from_secs(20));
        (summary, started.elapsed(), None, Some(error))
    };
    assert_eq!(summary["emitted_count"], 1);
    assert_eq!(
        summary["source_processing"]["parse_success_source_count"],
        1
    );
    if let Some(error) = &alert_refusal {
        assert!(
            error.contains(
                "could not persist sink-delivery alert: durable capacity exceeded: limit_kind=pending_events current=1 projected=2 limit=1"
            ),
            "not a post-commit alert refusal: {error}"
        );
    }
    let admitted = sustained_process::outbox(&outbox);
    let alerts = sustained_process::sink_alerts(&admitted);
    assert_eq!(
        alerts.len(),
        usize::from(byte_limit),
        "local sink-delivery alerts"
    );
    let canonical = sustained_process::canonical(&log);
    assert!(
        canonical
            .keys()
            .eq(admitted["identities"].as_object().unwrap().keys()),
        "committed journal and outbox identities differ"
    );
    assert_eq!(admitted["retry_rows"][0]["attempt_count"], 1);
    let expected_class = if matches!(mode, sustained_process::ResponseMode::Timeout) {
        "timeout"
    } else {
        "http_status"
    };
    assert_eq!(
        admitted["retry_rows"][0]["last_error_class"],
        expected_class
    );
    let due = admitted["retry_rows"][0]["next_attempt_at"]
        .as_u64()
        .unwrap();
    assert_eq!(
        due - admitted["retry_rows"][0]["updated_at"].as_u64().unwrap(),
        30000
    );
    assert_eq!(
        admitted["sink_errors"][0]["last_error_class"],
        expected_class
    );
    assert_eq!(
        admitted["sink_errors"][0]["last_error_at"],
        admitted["retry_rows"][0]["updated_at"]
    );
    let unix_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    assert!(
        due > unix_ms(),
        "retry must remain future during restart/rejection"
    );
    assert_eq!(
        receiver.requests.lock().unwrap().len(),
        1,
        "one durable attempt"
    );
    // Retryable work remains pending, not dead. Only source-generated work
    // occupies the queue; an admitted alert has no delivery row.
    assert_eq!(admitted["deliveries"]["pending"]["rows"], 1);
    assert_eq!(admitted["deliveries"]["dead"]["rows"], 0);
    assert_eq!(admitted["retained_events"], 1 + alerts.len());
    assert!(
        sustained_process::collections(&state)["seen_detection_fingerprints"]
            .as_u64()
            .unwrap()
            > 0,
        "source batch state was not committed"
    );
    let pending_bytes = admitted["deliveries"]["pending"]["payload_bytes"]
        .as_u64()
        .unwrap();
    assert!(pending_bytes > 0 && pending_bytes <= byte_cap);
    if let Some(alert) = alerts.first() {
        let alert_bytes = admitted["identities"][alert]["payload_bytes"]
            .as_u64()
            .unwrap();
        assert!(
            pending_bytes + alert_bytes <= byte_cap && pending_bytes * 2 > byte_cap,
            "fixed workload left the byte window: detection={pending_bytes} alert={alert_bytes} cap={byte_cap}"
        );
        let evidence = admitted["identities"][alert]["event"]["evidence"].to_string();
        assert!(
            evidence.contains("sink_delivery_failure")
                && evidence.contains(&format!(
                    "sink=remote type=splunk_hec class={expected_class}"
                )),
            "sink-delivery alert evidence: {evidence}"
        );
    }
    assert!(
        !fs::read_to_string(&log)
            .unwrap()
            .contains("synthetic-capacity-token"),
        "sink credential reached the canonical journal"
    );
    let full_queue_health =
        sustained_process::queue_health(temp.path(), &log, &state, &outbox, &admitted);
    match &running {
        Some(process) => measurements.observe(process.id()),
        // A reaped PID may be reused; never sample it.
        None => measurements.reset_process(fill_pid),
    }
    measurements.sample(
        "admitted-and-workload-capacity-full",
        admitted_latency,
        &state,
        &log,
    );
    measurements.source_counts(&summary);
    let settled = serde_json::json!({"outbox":admitted,"journal":sustained_process::journal(&log),"collections":sustained_process::collections(&state)});
    match &running {
        Some(process) => measurements.settled(process.id(), settled),
        None => {
            let sample = measurements.samples.last_mut().unwrap();
            sample["settled"] = settled;
            sample["memory_sampling_scope"] =
                Value::from("exited after post-commit alert refusal; memory unavailable");
        }
    }
    let state_before = fs::read(&state).unwrap();
    let journal_before = fs::read(&log).unwrap();
    let shutdown_ms = running.map(|process| {
        let shutdown_started = Instant::now();
        process.terminate();
        shutdown_started.elapsed().as_secs_f64() * 1000.0
    });
    let restart_started = Instant::now();
    let mut process = spawn("restart-full");
    let restarted = sustained_process::outbox(&outbox);
    assert_eq!(restarted["identities"], admitted["identities"]);
    assert_eq!(restarted["cursor"], admitted["cursor"]);
    assert!(unix_ms() < due, "restart missed future retry window");
    assert_eq!(restarted["retry_rows"], admitted["retry_rows"]);
    assert_eq!(restarted["sink_errors"], admitted["sink_errors"]);
    assert_eq!(
        receiver.requests.lock().unwrap().len(),
        1,
        "restart sent before due"
    );
    assert_eq!(fs::read(&state).unwrap(), state_before);
    assert_eq!(fs::read(&log).unwrap(), journal_before);
    measurements.observe(process.id());
    measurements.sample("restarted-full", restart_started.elapsed(), &state, &log);
    measurements.settled(
        process.id(),
        serde_json::json!({"outbox":restarted,"journal":sustained_process::journal(&log)}),
    );
    // Fixed 2000ms start-to-start cadence includes synchronous transport.
    thread::sleep(
        (started + Duration::from_millis(2000)).saturating_duration_since(Instant::now()),
    );
    process.before_write();
    let reject_started = Instant::now();
    let reject_lateness =
        reject_started.saturating_duration_since(started + Duration::from_millis(2000));
    fs::write(&rejected, &phases[1]).unwrap();
    let rejected_pid = process.id();
    let diagnostic = process.rejected(dimension);
    // The source batch itself is refused at admission, not a follow-up alert.
    assert!(
        !diagnostic.contains("sink-delivery alert"),
        "rejection was not pre-admission: {diagnostic}"
    );
    let refusal = if byte_limit {
        format!("limit_kind=pending_bytes current={pending_bytes} ")
    } else {
        "limit_kind=pending_events current=1 projected=2 limit=1".to_owned()
    };
    assert!(
        diagnostic.contains(&refusal),
        "rejection did not count the full queue: {diagnostic}"
    );
    let rejected_snapshot = sustained_process::outbox(&outbox);
    assert_eq!(
        fs::read(&log).unwrap(),
        journal_before,
        "overflow appended canonical journal"
    );
    let before: Value = serde_json::from_slice(&state_before).unwrap();
    let after: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for field in [
        "seen_source_fingerprints",
        "seen_detection_fingerprints",
        "baseline_snapshots",
        "baseline_source_contributions",
        "sqlite_ingestion_cursors",
        "install_inventory",
    ] {
        assert_eq!(before[field], after[field], "overflow advanced {field}");
    }
    let observations = |state: &Value| {
        let mut observations = state["source_observations"].clone();
        for value in observations.as_object_mut().unwrap().values_mut() {
            value.as_object_mut().unwrap().remove("last_seen_unix_ms");
        }
        observations
    };
    assert_eq!(
        observations(&before),
        observations(&after),
        "overflow promoted a source observation"
    );
    assert_eq!(rejected_snapshot["identities"], admitted["identities"]);
    assert_eq!(
        rejected_snapshot["cursor"], admitted["cursor"],
        "overflow advanced ingest cursor"
    );
    assert_eq!(rejected_snapshot["deliveries"]["pending"]["rows"], 1);
    assert!(unix_ms() < due, "rejection missed future retry window");
    assert_eq!(rejected_snapshot["retry_rows"], admitted["retry_rows"]);
    assert_eq!(rejected_snapshot["sink_errors"], admitted["sink_errors"]);
    assert_eq!(
        receiver.requests.lock().unwrap().len(),
        1,
        "rejection sent before due"
    );
    // The process has exited and been reaped; no live memory sample is
    // available for this stage, even if an earlier observation used this PID.
    measurements.reset_process(rejected_pid);
    measurements.sample(
        "rejected-before-append",
        reject_started.elapsed(),
        &state,
        &log,
    );
    measurements.samples.last_mut().unwrap()["settled"] =
        serde_json::json!({"outbox":rejected_snapshot,"journal":sustained_process::journal(&log)});
    measurements.samples.last_mut().unwrap()["memory_sampling_scope"] =
        Value::from("exited process; memory unavailable, not sampled after rejection");
    receiver
        .available
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let recovery_started = Instant::now();
    let mut process = spawn("recover");
    // Watch looks once a second, and the receiver can take most of another to answer.
    let deadline = recovery_started + Duration::from_millis(due.saturating_sub(unix_ms()) + 10_000);
    let recovered = loop {
        let snapshot = sustained_process::outbox(&outbox);
        assert_eq!(snapshot["identities"], admitted["identities"]);
        assert_eq!(snapshot["deliveries"]["dead"]["rows"], 0);
        if unix_ms() + 25 < due {
            assert_eq!(snapshot["retry_rows"], admitted["retry_rows"]);
            assert_eq!(snapshot["sink_errors"], admitted["sink_errors"]);
            assert_eq!(
                receiver.requests.lock().unwrap().len(),
                1,
                "recovery sent before due"
            );
        }
        if snapshot["deliveries"]["acked"]["rows"] == 1 {
            break snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "committed pending recovery deadline"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let recovery_latency = recovery_started.elapsed();
    measurements.observe(process.id());
    measurements.sample(
        "committed-pending-recovered",
        recovery_latency,
        &state,
        &log,
    );
    measurements.settled(
        process.id(),
        serde_json::json!({"outbox":recovered,"journal":sustained_process::journal(&log)}),
    );
    // Rewriting the rejected bytes is a genuine parser retry after capacity is
    // freed, not a manual enqueue or DB mutation.
    process.before_write();
    let retry_started = Instant::now();
    fs::write(&rejected, &phases[1]).unwrap();
    let retry_summary = process.health(retry_started + Duration::from_secs(20));
    let retry_latency = retry_started.elapsed();
    assert_eq!(retry_summary["emitted_count"], 1);
    assert_eq!(
        retry_summary["source_processing"]["parse_success_source_count"],
        1
    );
    process.quiet();
    let final_snapshot = sustained_process::outbox(&outbox);
    let recovered_queue_health =
        sustained_process::queue_health(temp.path(), &log, &state, &outbox, &final_snapshot);
    assert_eq!(final_snapshot["deliveries"]["pending"]["rows"], 0);
    assert_eq!(final_snapshot["deliveries"]["acked"]["rows"], 2);
    assert_eq!(final_snapshot["deliveries"]["dead"]["rows"], 0);
    assert_eq!(
        final_snapshot["retained_events"],
        2 + alerts.len(),
        "no duplicate promotion or silent loss"
    );
    for (id, payload) in admitted["identities"].as_object().unwrap() {
        assert_eq!(&final_snapshot["identities"][id], payload);
    }
    measurements.observe(process.id());
    measurements.sample(
        "rejected-source-admitted-after-recovery",
        retry_latency,
        &state,
        &log,
    );
    measurements.source_counts(&retry_summary);
    measurements.settled(process.id(), serde_json::json!({"outbox":final_snapshot,"journal":sustained_process::journal(&log),"collections":sustained_process::collections(&state)}));
    process.before_write();
    let repeat_started = Instant::now();
    fs::write(&rejected, &phases[1]).unwrap();
    let repeat = process.health(repeat_started + Duration::from_secs(20));
    let repeat_latency = repeat_started.elapsed();
    assert_eq!(repeat["emitted_count"], 0);
    assert!(
        repeat["detection_flow"]["state_deduplicated_detection_count"]
            .as_u64()
            .unwrap()
            > 0
    );
    process.quiet();
    assert_eq!(
        sustained_process::outbox(&outbox)["identities"],
        final_snapshot["identities"]
    );
    measurements.observe(process.id());
    measurements.sample(
        "recovered-source-deduplicated",
        repeat_latency,
        &state,
        &log,
    );
    measurements.source_counts(&repeat);
    measurements.settled(process.id(), serde_json::json!({"outbox":sustained_process::outbox(&outbox),"journal":sustained_process::journal(&log)}));
    process.terminate();
    let requests = receiver.finish();
    let canonical = sustained_process::canonical(&log);
    let identities = final_snapshot["identities"].as_object().unwrap();
    assert!(
        canonical.keys().eq(identities.keys()),
        "final journal and outbox identities differ"
    );
    for (id, event) in &canonical {
        assert_eq!(
            event, &identities[id]["event"],
            "journal/outbox JSON content parity"
        );
    }
    for request in &requests {
        let id = request["event_id"].as_str().unwrap();
        assert_eq!(
            request["event"], final_snapshot["identities"][id]["event"],
            "receiver/outbox JSON content parity"
        );
        assert_eq!(
            request["event"], canonical[id],
            "receiver/journal JSON content parity"
        );
    }
    for request in requests
        .iter()
        .skip(1)
        .filter(|r| r["event_id"] == requests[0]["event_id"])
    {
        assert!(
            request["received_unix_ms"].as_u64().unwrap() >= due,
            "received retry before stored due time"
        );
    }
    let mut accepted_ids = std::collections::BTreeSet::new();
    for request in requests.iter().filter(|r| r["status"] == 200) {
        let id = request["event_id"].as_str().unwrap();
        assert!(
            accepted_ids.insert(id),
            "duplicate successful receive for {id}"
        );
    }
    // Every source detection is accepted; the alert never reaches the sink
    // whose failure it records.
    assert!(
        accepted_ids.iter().copied().eq(identities
            .keys()
            .map(String::as_str)
            .filter(|id| !alerts.iter().any(|alert| alert == id))),
        "accepted IDs differ from retained source identities"
    );
    assert!(
        requests
            .iter()
            .all(|r| !alerts.iter().any(|alert| r["event_id"] == alert.as_str())),
        "sink-delivery alert routed to the failed sink"
    );
    let fill = if byte_limit {
        "phase A fill and local alert; TERM"
    } else {
        "phase A fill committed, then exit on refused alert"
    };
    let recipe = format!(
        "codex first.jsonl/rejected.jsonl initially empty; compiled defaults; {fill}; same-binary restart before due; phase B rejected before append; restore same receiver; same-binary restart; ack pending before separate 30s deadline; phase B retry then dedup; pending_events={count_cap}; pending_bytes={byte_cap}; timeout={timeout_ms}ms; retry_base=30000ms; debounce=100ms; min_scan_interval=0ms; quiet=250ms"
    );
    measurements.finish(&[&phases[0],&phases[1],recipe.as_bytes()], "ordered two synthetic fixed source phases plus deterministic capacity recipe; actual binary admission only", serde_json::json!({
        "recipe":recipe,"recipe_sha256":hex::encode(sha2::Sha256::digest(recipe.as_bytes())),
        "max_pending_events":count_cap,"max_pending_bytes":byte_cap,"saturated_dimension":dimension,
        "full_definition":"cannot admit one more fixed-size synthetic detection; byte cap need not be exactly filled; bytes budget one local-only sink alert, count does not",
        "fill_to_reject_start_cadence_ms":2000,"reject_schedule_lateness_ms":reject_lateness.as_secs_f64()*1000.0,
        "fill_to_reject_schedule_cadence_misses":u64::from(reject_lateness >= Duration::from_millis(2000)),
        "source_to_health_cadence_misses":([admitted_latency,retry_latency,repeat_latency].iter().filter(|d| **d >= Duration::from_millis(2000)).count()),
        "processing_only_latency":"UNAVAILABLE; source-to-health includes synchronous transport",
        "shutdown_ms":shutdown_ms,"configured_transport_timeout_ms":timeout_ms,
        "outage_response_delay_ms":mode.delay(false).as_millis(),"restored_response_delay_ms":mode.delay(true).as_millis(),
        "stored_retry_due_unix_ms":due,"stored_retry_schedule_delay_ms":due-admitted["retry_rows"][0]["updated_at"].as_u64().unwrap(),
        "debounce_ms":100,"min_scan_interval_ms":0,"quiet_ms":250,"recovery_deadline_ms":30000,
        "retry_max_attempts":100,"retry_base_delay_ms":30000,"receiver_retry_after_seconds":2,
        "receiver":"synthetic loopback HEC; received requests logged before response/stall; server response writes are not client completion",
        "rules":"compiled defaults","client":"codex","allow_fixtures":true,"install_inventory_disabled":true,
        "fixed_source_paths":["codex/sessions/first.jsonl","codex/sessions/rejected.jsonl"],
        "fixed_session_id":"uc001-positive","iterations":"unbounded watch, explicit TERM; overflow and refused alert exit nonzero",
        "binary_hash_unchanged_across_restart":binary_hash,"config_unchanged_across_restart":true,
        "latency_roles":"process write-to-health, restart-to-ready, write-to-rejection, restore/restart-to-persisted-ack; receiver request-to-response is separate",
    }), serde_json::json!({
        "receiver_requests":requests,"recovery_ms":recovery_latency.as_secs_f64()*1000.0,
        "capacity_rejection_diagnostic":diagnostic,
        "post_commit_alert_refusal_diagnostic":alert_refusal,"local_sink_alert_ids":alerts,
        "cursor_scope":"canonical JSONL ingest cursor and JSONL source dedup/baseline progress; no SQLite source parser cursor exercised",
        "semantics":"at least once; request counts are controlled observation, not an exactly-once guarantee",
        "retention":"pending caps do not cap acked/dead history, retained payload bytes or SQLite physical bytes",
        "exposed_queue_health":{"full":full_queue_health,"recovered":recovered_queue_health},
    }));
}
