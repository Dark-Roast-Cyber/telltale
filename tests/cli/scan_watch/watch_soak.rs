//! Sustained watch load and soak runs (run explicitly).

use super::*;

#[test]
#[ignore = "60-cycle settled Linux process characterization; run explicitly"]
fn watch_synthetic_sustained_settled_cycles() {
    watch_synthetic_settled_case("watch-sustained-60-settled", 60, 1000, 1);
}

#[test]
#[ignore = "two-hour fixed-identity settled process characterization; run explicitly"]
fn watch_synthetic_multi_hour_settled_cycles() {
    watch_synthetic_settled_case("watch-multi-hour-settled", 7201, 1000, 1);
}

#[test]
#[ignore = "fixed one-source load tier; run explicitly"]
fn watch_synthetic_fixed_load_1_settled_cycles() {
    watch_synthetic_settled_case("watch-fixed-load-1-settled", 120, 2000, 1);
}

#[test]
#[ignore = "fixed sixteen-source load tier; run explicitly"]
fn watch_synthetic_fixed_load_16_settled_cycles() {
    watch_synthetic_settled_case("watch-fixed-load-16-settled", 120, 2000, 16);
}

#[test]
#[ignore = "fixed sixty-four-source load tier; run explicitly"]
fn watch_synthetic_fixed_load_64_settled_cycles() {
    watch_synthetic_settled_case("watch-fixed-load-64-settled", 120, 2000, 64);
}

#[test]
fn settled_write_overrun_is_observed_only_for_one_source() {
    assert!(!sustained_process::settled_write_overrun(1, 99.9));
    assert!(!sustained_process::settled_write_overrun(16, 99.9));
    assert!(sustained_process::settled_write_overrun(1, 100.0));
    assert!(sustained_process::settled_write_overrun(1, 113.4));
    for source_count in [16, 64] {
        let panic = std::panic::catch_unwind(|| {
            sustained_process::settled_write_overrun(source_count, 100.0)
        })
        .unwrap_err();
        assert!(
            panic
                .downcast_ref::<String>()
                .unwrap()
                .contains("tier writes exceeded debounce batch"),
            "{source_count} sources"
        );
    }
    assert_eq!(sustained_process::workload_positive(0).len(), 708);
    assert_eq!(sustained_process::workload_positive(1).len(), 708);
}

fn watch_synthetic_settled_case(
    name: &'static str,
    default_cycles: u64,
    cadence_ms: u64,
    source_count: usize,
) {
    let _guard = watch_process_guard();
    sustained_process::report_directory();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("stores");
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let base_phases = [
        sustained_process::workload_positive(0),
        sustained_process::workload_positive(1),
    ];
    assert_eq!(base_phases[0].len(), 708);
    let legacy_identity = default_cycles == 60 || default_cycles == 7201;
    let session_ids = (0..source_count)
        .map(|index| {
            if legacy_identity {
                "uc001-positive".to_owned()
            } else {
                format!("fixed-load-{index:03}")
            }
        })
        .collect::<Vec<_>>();
    let sources = (0..source_count)
        .map(|index| {
            sessions.join(if legacy_identity {
                "fixed.jsonl".to_owned()
            } else {
                format!("fixed-{index:03}.jsonl")
            })
        })
        .collect::<Vec<_>>();
    let phases = (0..source_count)
        .map(|index| {
            base_phases.each_ref().map(|phase| {
                String::from_utf8(phase.clone())
                    .unwrap()
                    .replace("uc001-positive", &session_ids[index])
                    .into_bytes()
            })
        })
        .collect::<Vec<_>>();
    for (source, phase) in sources.iter().zip(&phases) {
        assert_eq!(phase[0].len(), 708);
        assert_eq!(phase[0].len(), phase[1].len());
        fs::write(source, &phase[1]).unwrap();
    }
    let cycles = std::env::var("TELLTALE_WORKLOAD_CYCLES")
        .ok()
        .map(|v| v.parse::<u64>().expect("positive smoke cycle count"))
        .unwrap_or(default_cycles);
    assert!(
        cycles > 0 && cycles <= default_cycles,
        "TELLTALE_WORKLOAD_CYCLES only shortens the fixed default for developer smoke"
    );
    let state = temp.path().join("state.json");
    let log = temp.path().join("events.jsonl");
    let mut command = sustained_process::command(temp.path(), &root, &state);
    command
        .args([
            "--no-local-config",
            "--log-rotate-max-size",
            "1",
            "--log-rotate-keep",
            "2",
        ])
        .arg("--log-path")
        .arg(&log);
    let mut process = sustained_process::Process::watch(&mut command, temp.path(), "sustained");
    process.ready(&sessions);
    let mut measurements = workload::Measurements::new(name);
    let epoch = Instant::now();
    let mut postwarm_rss = Vec::new();
    let mut overruns = Vec::new();
    let mut postwarm_collections = None;
    let mut postwarm_journal = None;
    let mut fd_baseline = None;
    let mut parsed_records = None;
    let mut cadence_met = true;
    let mut state_bytes_by_phase = [None, None];
    let mut latenesses = Vec::new();
    let mut write_times = Vec::new();
    let mut cadence_misses = 0;
    let mut write_overruns = Vec::new();
    let window_cycles = if default_cycles == 7201 { 300 } else { 12 };
    for cycle in 0..cycles {
        let scheduled = epoch + Duration::from_millis(cycle * cadence_ms);
        thread::sleep(scheduled.saturating_duration_since(Instant::now()));
        if default_cycles == 7201 && cycles == default_cycles && cycle == cycles - 1 {
            let first_write = epoch + Duration::from_secs_f64(write_times[0]);
            thread::sleep(
                (first_write + Duration::from_secs(7200)).saturating_duration_since(Instant::now()),
            );
        }
        process.before_write();
        let started = Instant::now();
        let lateness = started.saturating_duration_since(scheduled);
        latenesses.push(lateness.as_secs_f64() * 1000.0);
        write_times.push(started.duration_since(epoch).as_secs_f64());
        if lateness >= Duration::from_millis(10) {
            overruns.push(serde_json::json!({"cycle":cycle, "schedule_lateness_ms":lateness.as_secs_f64()*1000.0}));
        }
        let mut per_write_lateness_ms = Vec::with_capacity(source_count);
        for (source, phase) in sources.iter().zip(&phases) {
            per_write_lateness_ms.push(
                Instant::now()
                    .saturating_duration_since(scheduled)
                    .as_secs_f64()
                    * 1000.0,
            );
            fs::write(source, &phase[cycle as usize % 2]).unwrap();
        }
        let batch_write_ms = started.elapsed().as_secs_f64() * 1000.0;
        if sustained_process::settled_write_overrun(source_count, batch_write_ms) {
            write_overruns
                .push(serde_json::json!({"cycle":cycle, "batch_write_ms":batch_write_ms}));
        }
        let summary = process.health(started + Duration::from_secs(20));
        let latency = started.elapsed();
        assert_eq!(
            summary["source_processing"]["parse_success_source_count"],
            source_count as u64
        );
        assert_eq!(
            summary["source_processing"]["parsed_record_count"],
            source_count as u64 * 3
        );
        assert!(summary["detection_count"].as_u64().unwrap() > 0);
        assert_eq!(
            parsed_records
                .get_or_insert(summary["source_processing"]["parsed_record_count"].clone()),
            &summary["source_processing"]["parsed_record_count"]
        );
        if cycle >= 2 {
            assert_eq!(summary["emitted_count"], 0);
            assert!(
                summary["detection_flow"]["state_deduplicated_detection_count"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
        } else {
            assert!(summary["emitted_count"].as_u64().unwrap() > 0);
        }
        process.quiet();
        measurements.observe(process.id());
        measurements.sample("settled-cycle", latency, &state, &log);
        measurements.source_counts(&summary);
        let collections = sustained_process::collections(&state);
        let journal = sustained_process::journal(&log);
        assert!(journal["file_count"].as_u64().unwrap() <= 3);
        if cycle >= 12 {
            let bytes = fs::metadata(&state).unwrap().len();
            assert_eq!(
                *state_bytes_by_phase[cycle as usize % 2].get_or_insert(bytes),
                bytes,
                "fixed phase state bytes grew"
            );
            assert_eq!(
                postwarm_collections.get_or_insert(collections.clone()),
                &collections
            );
            assert_eq!(
                postwarm_journal.get_or_insert(journal.clone()),
                &journal,
                "deduplicated steady cycles grew retained journal"
            );
        }
        measurements.settled(process.id(), serde_json::json!({
            "cycle":cycle, "phase":cycle%2, "schedule_lateness_ms":lateness.as_secs_f64()*1000.0,
            "elapsed_since_epoch_ms":epoch.elapsed().as_secs_f64()*1000.0,
            "batch_write_ms":batch_write_ms,"source_bytes":708*source_count,"source_records":3*source_count,
            "per_source_write_schedule_lateness_ms":per_write_lateness_ms,
            "quiet_ms":250, "collections":collections, "journal":journal,
            "queue":"NOT CONFIGURED", "terminal_history":"NOT CONFIGURED",
        }));
        // Procfs is a prerequisite of this Linux-only case, not an RSS cap.
        let sample = measurements.samples.last();
        if let Some(sample) = sample {
            let fd = sample["settled_fd_count"]
                .as_u64()
                .expect("settled FD measurement");
            if cycle >= 12 {
                let baseline = *fd_baseline.get_or_insert(fd);
                assert!(
                    fd <= baseline,
                    "fixed watch workload accumulated descriptors"
                );
                postwarm_rss.push(
                    sample["settled_current_rss_kib"]
                        .as_u64()
                        .expect("settled RSS measurement"),
                );
            }
        }
        let met = latency < Duration::from_millis(cadence_ms);
        cadence_met &= met;
        cadence_misses += u64::from(!met);
        if cycle % 60 == 0 {
            let directory = std::env::var_os("TELLTALE_WORKLOAD_REPORT_DIR").unwrap();
            fs::write(Path::new(&directory).join(format!("{name}.partial.json")), serde_json::to_vec(&serde_json::json!({
                "status":"INCOMPLETE", "completed_cycles":cycle+1,"requested_cycles":cycles,"default_cycles":default_cycles,
                "elapsed_seconds":epoch.elapsed().as_secs_f64(),"samples":measurements.samples,
                "write_overruns":write_overruns,
                "note":"periodic checkpoint; not full-duration acceptance evidence",
            })).unwrap()).unwrap();
        }
    }
    // Final sample above is alive and quiet; termination is not the sample.
    let actual_elapsed = epoch.elapsed().as_secs_f64();
    let shutdown_started = Instant::now();
    process.terminate();
    let shutdown_ms = shutdown_started.elapsed().as_secs_f64() * 1000.0;
    let windows = postwarm_rss
        .chunks(window_cycles)
        .enumerate()
        .map(|(index, window)| {
            let start_cycle = 12 + index*window_cycles;
            let end_cycle = start_cycle+window.len()-1;
            let samples = &measurements.samples[start_cycle..=end_cycle];
            let mut latencies = samples.iter().map(|s| s["latency_ms"].as_f64().unwrap()).collect::<Vec<_>>();
            latencies.sort_by(f64::total_cmp);
            serde_json::json!({
                "count":window.len(), "min_kib":window.iter().min(), "max_kib":window.iter().max(),
                "mean_kib":window.iter().sum::<u64>() as f64 / window.len() as f64,
                "start_cycle":start_cycle,"end_cycle":end_cycle,
                "start_elapsed_seconds":write_times[start_cycle],"end_elapsed_seconds":write_times[end_cycle],
                "rss_first_kib":window.first(),"rss_last_kib":window.last(),
                "latency_ms":{"p50":latencies[(latencies.len()*50).div_ceil(100)-1],"p95":latencies[(latencies.len()*95).div_ceil(100)-1],"max":latencies.last()},
                "max_schedule_lateness_ms":samples.iter().map(|s| s["settled"]["schedule_lateness_ms"].as_f64().unwrap()).max_by(f64::total_cmp),
            })
        })
        .collect::<Vec<_>>();
    let monotonic = if postwarm_rss.len() > 1 {
        Some(
            postwarm_rss.windows(2).all(|w| w[1] >= w[0])
                && postwarm_rss.last() > postwarm_rss.first(),
        )
    } else {
        None
    };
    let x = &write_times[write_times.len().min(12)..];
    let slope = if x.len() > 1 {
        let mx = x.iter().sum::<f64>() / x.len() as f64;
        let my = postwarm_rss.iter().sum::<u64>() as f64 / x.len() as f64;
        let denominator = x.iter().map(|v| (v - mx).powi(2)).sum::<f64>();
        Some(
            x.iter()
                .zip(&postwarm_rss)
                .map(|(a, b)| (a - mx) * (*b as f64 - my))
                .sum::<f64>()
                / denominator
                * 3600.0,
        )
    } else {
        None
    };
    latenesses.sort_by(f64::total_cmp);
    let late_percentile =
        |p: usize| latenesses[(latenesses.len() * p).div_ceil(100).saturating_sub(1)];
    let recipe = format!(
        "codex {source_count} fixed paths/session IDs precreated phase B; compiled defaults; {cycles} alternating 708-byte/3-record A/B cycles; warmup 12; epoch+cycle*{cadence_ms}ms; batch within debounce; health then >=250ms quiet; rotation_size=1; rotation_keep=2; TERM after final live sample"
    );
    let mut fixtures = phases
        .iter()
        .flat_map(|p| p.iter().map(Vec::as_slice))
        .collect::<Vec<_>>();
    fixtures.push(recipe.as_bytes());
    measurements.finish(&fixtures, "ordered fixed-size synthetic phases for every fixed identity plus deterministic sustained recipe", serde_json::json!({
        "recipe":recipe,"recipe_sha256":hex::encode(sha2::Sha256::digest(recipe.as_bytes())),
        "cycles":cycles,"default_cycles":default_cycles,"developer_cycle_override":std::env::var("TELLTALE_WORKLOAD_CYCLES").ok(),
        "full_default_duration_measured":cycles == default_cycles,"actual_elapsed_seconds":actual_elapsed,
        "first_to_last_write_seconds":write_times.last().unwrap()-write_times.first().unwrap(),"shutdown_ms":shutdown_ms,
        "warmup_cycles":12, "cadence_ms":cadence_ms, "cadence":"scheduled epoch, never rescheduled after slow cycles",
        "cadence_misses":cadence_misses,"schedule_lateness_ms":{"p50":late_percentile(50),"p95":late_percentile(95),"max":latenesses.last()},
        "scheduled_cadence_misses":latenesses.iter().filter(|ms| **ms >= cadence_ms as f64).count(),
        "schedule_overrun_threshold_ms":10, "schedule_overruns":overruns,
        "write_overrun_threshold_ms":100, "write_overrun_count":write_overruns.len(), "write_overruns":write_overruns,
        "write_guard":"multiple sources assert every batch write <100ms; one source records >=100ms driver writes as write_overruns (recipe text unchanged for workload fingerprint continuity)",
        "write_to_health_within_cadence":cadence_met,
        "debounce_ms":100, "min_scan_interval_ms":0, "quiet_ms":250,
        "rules":"compiled defaults", "client":"codex", "allow_fixtures":true, "no_local_config":true,
        "install_inventory_disabled":true, "log_rotate_max_size":1, "log_rotate_keep":2,
        "source_count":source_count, "bytes_per_source":708,"source_bytes":708*source_count, "source_records":3*source_count,
        "fixed_source_paths":sources.iter().map(|p| p.strip_prefix(&root).unwrap().to_string_lossy()).collect::<Vec<_>>(),
        "fixed_session_ids":session_ids,
        "queue":"NOT CONFIGURED","terminal_history":"NOT CONFIGURED",
        "iterations":"unbounded watch, explicit TERM after final settled sample",
    }), serde_json::json!({
        "postwarm_rss_samples_kib":postwarm_rss, "window_cycles":window_cycles,"rss_windows":windows,
        "linear_rss_slope_kib_per_hour":slope,"rss_characterization_flag":"REQUIRES OWNER INTERPRETATION; no universal RSS bound",
        "postwarm_nondecreasing_with_net_growth":monotonic,
        "sampling":"current live VmRSS after health plus >=250ms quiet; warmup excluded; HWM reported separately",
        "interpretation":"trajectory and slope diagnostic, not a definitive leak test or RSS cap; oscillation does not establish absence of a leak",
    }));
    assert!(
        cadence_met,
        "write-to-health exceeded stated cadence; see workload report"
    );
    if default_cycles == 7201 && cycles == default_cycles {
        assert!(
            write_times.last().unwrap() - write_times.first().unwrap() >= 7200.0,
            "two-hour first-to-last gate; see report"
        );
    }
}

#[test]
#[ignore = "Phase 4 synthetic watch soak; run explicitly on Linux"]
fn watch_synthetic_multi_cycle_soak() {
    let _watch_guard = watch_process_guard();
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(&sessions).expect("codex sessions dir");
    let malformed_path = sessions.join("malformed-source.jsonl");
    fs::copy(
        Path::new("tests/fixtures/rule_samples/malformed-source.jsonl"),
        &malformed_path,
    )
    .expect("copy malformed fixture");
    let valid_later_path = sessions.join("uc001-positive.jsonl");
    let valid_later = include_bytes!(
        "../../../tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl"
    );
    let valid_second_path = sessions.join("uc001-positive-server-instructions.jsonl");
    let valid_second = include_bytes!(
        "../../../tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive-server-instructions.jsonl"
    );
    let valid_third_path = sessions.join("uc001-positive-tool-description.jsonl");
    let valid_third = include_bytes!(
        "../../../tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive-tool-description.jsonl"
    );
    for path in [&valid_later_path, &valid_second_path, &valid_third_path] {
        fs::write(path, b"").expect("pre-create valid source");
    }

    let log_path = temp.path().join("telltale-events.jsonl");
    let state_path = temp.path().join("telltale-state.json");
    let mut child = WatchChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .env("HOME", temp.path())
            .args([
                "watch",
                "--allow-fixtures",
                "--no-local-config",
                "--client",
                "codex",
                "--iterations",
                "6",
                "--debounce-ms",
                "100",
                "--min-scan-interval-ms",
                "0",
                "--install-inventory-disabled",
                "--log-rotate-max-size",
                "1",
                "--log-rotate-keep",
                "2",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log_path)
            .arg("--state-path")
            .arg(&state_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn telltale watch soak"),
    );

    let (summary_tx, summary_rx) = mpsc::channel();
    let stdout = child.child_mut().stdout.take().expect("watch stdout");
    let stdout_reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if summary_tx.send(line).is_err() {
                break;
            }
        }
    });
    let pid = child.id();
    let measurements = std::cell::RefCell::new(workload::Measurements::new("watch-six-cycles"));
    let proc_fd_path = format!("/proc/{pid}/fd");
    wait_for_watch_ready(child.child_mut(), &sessions);
    let fd_count = || {
        let mut count = 0;
        for entry in fs::read_dir(&proc_fd_path).expect("read child file descriptors") {
            entry.expect("read child file descriptor");
            count += 1;
        }
        count
    };

    let wait_for_next_scan = |child: &mut std::process::Child,
                              path: &Path,
                              contents: &[u8],
                              allow_exit_during_quiet: bool| {
        match summary_rx.try_recv() {
            Ok(_) => panic!("unexpected extra watch summary before single-cycle write"),
            Err(mpsc::TryRecvError::Disconnected) => {
                panic!("watch summary reader disconnected before single-cycle write")
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        fs::write(path, contents).expect("trigger exactly one watch event");
        let started = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(20);
        let summary = loop {
            measurements.borrow_mut().observe(pid);
            match summary_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(line) => break serde_json::from_str::<Value>(&line).expect("summary json"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("watch summary reader disconnected before scan completed")
                }
            }
            if let Some(status) = child.try_wait().expect("poll telltale watch") {
                panic!("telltale watch exited before scan completed: {status:?}")
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("telltale watch did not complete the single triggered scan within timeout")
            }
        };
        measurements.borrow_mut().sample(
            "write-to-health-summary",
            started.elapsed(),
            &state_path,
            &log_path,
        );
        let quiet_deadline = Instant::now() + Duration::from_millis(150);
        while Instant::now() < quiet_deadline {
            let remaining = quiet_deadline.saturating_duration_since(Instant::now());
            match summary_rx.recv_timeout(remaining.min(Duration::from_millis(20))) {
                Ok(_) => panic!("extra watch summary followed a single-cycle write"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if !allow_exit_during_quiet {
                        panic!("watch summary reader disconnected during quiet period")
                    }
                    thread::sleep(remaining);
                    break;
                }
            }
            if child
                .try_wait()
                .expect("poll telltale watch quiet period")
                .is_some()
                && !allow_exit_during_quiet
            {
                panic!("telltale watch exited unexpectedly during quiet period")
            }
        }
        summary
    };
    let telemetry_paths = || {
        fs::read_dir(temp.path())
            .expect("read telemetry directory")
            .map(|entry| entry.expect("telemetry entry").path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name == "telltale-events.jsonl"
                            || (name.starts_with("telltale-events-") && name.ends_with(".jsonl"))
                    })
            })
            .collect::<Vec<_>>()
    };
    let rotated_paths = || {
        telemetry_paths()
            .into_iter()
            .filter(|path| path != &log_path)
            .collect::<Vec<_>>()
    };
    let read_events = || {
        telemetry_paths()
            .iter()
            .flat_map(|path| {
                fs::read_to_string(path)
                    .expect("read telemetry file")
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let assert_detection = |session_id: &str| {
        assert!(
            read_events().iter().any(|event| {
                event["event_type"] == "detection" && event["session_id"] == session_id
            }),
            "expected detection for {session_id} after its scan"
        );
    };
    let malformed = fs::read(&malformed_path).expect("read malformed fixture");
    let mut summaries = Vec::new();
    summaries.push(wait_for_next_scan(
        child.child_mut(),
        &malformed_path,
        &malformed,
        false,
    ));
    assert_eq!(summaries[0]["event_type"], "health");
    assert_eq!(summaries[0]["detection_count"], 1);
    assert_eq!(summaries[0]["emitted_count"], 1);
    assert_eq!(summaries[0]["delivery"]["status"], "delivered");
    let first_events = fs::read_to_string(&log_path).expect("first telemetry");
    assert!(first_events.lines().any(|line| {
        serde_json::from_str::<Value>(line).expect("first event json")["event_type"]
            == "scanner_error"
    }));
    let fd_baseline = fd_count();
    let mut fd_counts: Vec<usize> = vec![fd_baseline];

    let read_state = || {
        let bytes = fs::read(&state_path).expect("scanner state");
        let state = serde_json::from_slice::<Value>(&bytes).expect("scanner state json");
        (state, bytes.len())
    };
    let (first_state, first_state_bytes) = read_state();
    let first_state_mtime = fs::metadata(&state_path)
        .expect("first state metadata")
        .modified()
        .expect("first state mtime");

    let run_noop = |child: &mut std::process::Child,
                    path: &Path,
                    contents: &[u8],
                    prior_state: &Value,
                    prior_mtime: std::time::SystemTime| {
        thread::sleep(Duration::from_millis(2_100));
        let summary = wait_for_next_scan(child, path, contents, false);
        let fd_sample = fd_count();
        let (state, bytes) = read_state();
        let mtime = fs::metadata(&state_path)
            .expect("no-op state metadata")
            .modified()
            .expect("no-op state mtime");
        assert_eq!(&state, prior_state);
        assert_eq!(mtime, prior_mtime);
        assert_eq!(summary["event_type"], "health");
        assert_eq!(summary["detection_count"], 1);
        assert_eq!(summary["emitted_count"], 0);
        assert_eq!(summary["delivery"]["status"], "delivered");
        (summary, state, bytes, mtime, fd_sample)
    };

    let (second_summary, second_state, second_state_bytes, _, second_fd) = run_noop(
        child.child_mut(),
        &malformed_path,
        &malformed,
        &first_state,
        first_state_mtime,
    );
    summaries.push(second_summary);
    fd_counts.push(second_fd);

    let valid_summary =
        wait_for_next_scan(child.child_mut(), &valid_later_path, valid_later, false);
    assert_eq!(valid_summary["emitted_count"], 1);
    summaries.push(valid_summary);
    assert_detection("uc001-positive");
    fd_counts.push(fd_count());
    let (state_after_valid, valid_state_bytes) = read_state();
    let valid_state_mtime = fs::metadata(&state_path)
        .expect("valid state metadata")
        .modified()
        .expect("valid state mtime");
    assert_ne!(state_after_valid, second_state);
    let first_rotated_paths = rotated_paths();
    assert_eq!(first_rotated_paths.len(), 1);
    let oldest_rotated_path = first_rotated_paths
        .into_iter()
        .next()
        .expect("first rotated path");

    let (no_op_summary, _state_after_noop, no_op_state_bytes, _, no_op_fd) = run_noop(
        child.child_mut(),
        &valid_later_path,
        valid_later,
        &state_after_valid,
        valid_state_mtime,
    );
    summaries.push(no_op_summary);
    fd_counts.push(no_op_fd);

    let followup_sources: [(&Path, &[u8], &str, bool); 2] = [
        (
            &valid_second_path,
            valid_second,
            "uc001-positive-server-instructions",
            false,
        ),
        (
            &valid_third_path,
            valid_third,
            "uc001-positive-tool-description",
            true,
        ),
    ];
    let mut scanner_errors_before_pruning = 0;
    for (index, (path, contents, session_id, terminal)) in followup_sources.into_iter().enumerate()
    {
        let summary = wait_for_next_scan(child.child_mut(), path, contents, terminal);
        assert_eq!(summary["emitted_count"], 1);
        summaries.push(summary);
        assert_detection(session_id);
        if index == 0 {
            fd_counts.push(fd_count());
            scanner_errors_before_pruning = read_events()
                .iter()
                .filter(|event| event["event_type"] == "scanner_error")
                .count();
            assert_eq!(scanner_errors_before_pruning, 1);
        }
    }

    let exit_deadline = Instant::now() + Duration::from_secs(20);
    let final_status = loop {
        if let Some(status) = child
            .child_mut()
            .try_wait()
            .expect("poll final telltale watch")
        {
            break status;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.child_mut().kill();
            let _ = child.child_mut().wait();
            panic!("telltale watch did not exit after finite soak iterations")
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(
        final_status.success(),
        "watch soak failed: {final_status:?}"
    );
    let exited_child = child.disarm();
    let output = exited_child
        .wait_with_output()
        .expect("collect telltale watch output");
    stdout_reader.join().expect("join watch summary reader");
    assert!(!Path::new(&proc_fd_path).exists());

    assert_eq!(summaries.len(), 6, "every triggered scan must complete");
    assert!(
        summaries
            .iter()
            .all(|summary| summary["event_type"] == "health")
    );
    assert!(summaries[2]["detection_count"].as_u64().unwrap_or(0) > 0);
    assert!(summaries[4]["detection_count"].as_u64().unwrap_or(0) > 0);
    assert!(summaries[5]["detection_count"].as_u64().unwrap_or(0) > 0);
    assert_success(&output);

    let rotated_count = rotated_paths().len();
    assert_eq!(rotated_count, 2, "rotation should retain exactly two files");
    assert!(!oldest_rotated_path.exists());

    let events = read_events();
    assert!(events.iter().any(|event| {
        event["event_type"] == "detection" && event["session_id"] == "uc001-positive"
    }));
    assert!(events.iter().any(|event| {
        event["event_type"] == "detection"
            && event["session_id"] == "uc001-positive-server-instructions"
    }));
    assert!(events.iter().any(|event| {
        event["event_type"] == "detection"
            && event["session_id"] == "uc001-positive-tool-description"
    }));

    assert!(
        fd_counts
            .iter()
            .all(|count| *count <= fd_baseline.saturating_add(2)),
        "watch fd count exceeded the justified two-descriptor delta from baseline {fd_baseline}: {fd_counts:?}"
    );
    println!(
        "watch soak measurements: cycles={} state_bytes=[{first_state_bytes},{second_state_bytes},{valid_state_bytes},{no_op_state_bytes}] fd_baseline={fd_baseline} fd_counts={fd_counts:?} rotated_files={rotated_count} scanner_errors_before_pruning={scanner_errors_before_pruning}",
        summaries.len(),
    );
    let retained_paths = telemetry_paths();
    measurements.borrow().finish(&[&malformed, valid_later, valid_second, valid_third], "ordered-source-fixture-bytes; empty files and six-cycle write order defined by case generator",
        serde_json::json!({"command": "watch --allow-fixtures --no-local-config --client codex --iterations 6 --debounce-ms 100 --min-scan-interval-ms 0 --install-inventory-disabled --log-rotate-max-size 1 --log-rotate-keep 2 --root <isolated> --log-path <isolated> --state-path <isolated>", "rules": "compiled defaults", "cadence_ms": null, "cold_os_cache": false}),
        serde_json::json!({"state_bytes": [first_state_bytes, second_state_bytes, valid_state_bytes, no_op_state_bytes], "fd_counts": fd_counts, "rotated_files": rotated_count, "retained_log_bytes": retained_paths.iter().map(|p| fs::metadata(p).unwrap().len()).sum::<u64>(), "retained_event_count": events.len(), "outbox": null, "queue": null}));
}
