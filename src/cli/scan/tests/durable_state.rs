use super::*;

/// A durable scan whose outbox parent another user could read (`0755` on
/// Unix, a `Users` read grant on Windows) fails before scanner-state progress, the
/// canonical JSONL append or any delivery, and never falls back to best effort.
#[test]
fn durable_scan_with_a_shared_outbox_parent_rejects_before_state_progress_or_fallback() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("synthetic-root");
    fs::create_dir_all(&root).expect("synthetic root");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let shared = temp.path().join("shared");
    fs::create_dir(&shared).expect("shared outbox parent");
    fs::write(shared.join("other"), b"").expect("a file of another use");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).expect("shared mode");
    }
    #[cfg(windows)]
    {
        // A folder in the user profile inherits only the user, SYSTEM and
        // Administrators, which owner-only accepts; grant Users as a folder
        // elsewhere typically inherits.
        let output = std::process::Command::new("icacls")
            .arg(&shared)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"])
            .output()
            .expect("run icacls");
        assert!(output.status.success(), "{output:?}");
    }
    let outbox_path = shared.join("outbox.sqlite");

    let mut initial_state = ScanState::default();
    initial_state
        .seen_source_fingerprints
        .insert("synthetic-existing-fingerprint".to_string());
    initial_state.save(&state_path).expect("save initial state");
    let state_before = fs::read(&state_path).expect("read initial state");

    let delivery_calls = Arc::new(AtomicUsize::new(0));
    let mut sinks = SinkSet::new();
    sinks.add_canonical_first_write_path_with_rotation_and_keep(
        "jsonl",
        Box::new(LocalJsonlSink::with_rotation(
            &log_path,
            RotationConfig::disabled(),
        )),
        log_path.clone(),
        None,
        None,
    );
    sinks.add_best_effort(
        "synthetic",
        Box::new(CountingSink {
            calls: Arc::clone(&delivery_calls),
        }),
    );
    sinks.enable_persistent_replay_with_capacity(
        outbox_path.clone(),
        vec!["synthetic".to_string()],
        crate::sink::outbox::CapacityLimits::default(),
    );

    let rules = RuleInputs::default();
    let project_config_paths = Vec::new();
    let clients = Vec::new();
    let runtime = serde_json::json!({});
    let effective_configuration = serde_json::json!({});
    let process_chain = telltale_rules::process_chain::load_default_process_chain_rules().unwrap();
    let discovery_root = crate::discovery::DiscoveryRoot::from(&root);
    let config = ScanConfig {
        history: false,
        execution: ScanExecutionConfig {
            risk_thresholds: Default::default(),
            session_scoring: Default::default(),
            root: &root,
            discovery_root: &discovery_root,
            log_path: &log_path,
            sinks: &sinks,
            state_path: &state_path,
            dry_run: false,
            emit_activity: false,
            emit_session_risk_summary: false,
            allow_fixtures: true,
            rules: &rules,
            allowlist_path: None,
            baseline_deviation_scoring: false,
            clients: &clients,
            project_config_paths: &project_config_paths,
            install_inventory_interval_seconds: None,
            health_heartbeat_interval_seconds: None,
            process_chain: Some(&process_chain),
            operational_alerts: Default::default(),
            max_source_bytes: None,
            summary: SummaryForm::Full,
            runtime: &runtime,
            effective_configuration: &effective_configuration,
            tokenization: None,
        },
        backfill: false,
        rebuild_baselines: false,
        fail_on_source_errors: false,
        max_sources: None,
        diagnostics: None,
        large_sources: None,
    };

    let error = match run_scan(config, ScanTargets::Full, StateSavePolicy::Always) {
        Ok(_) => panic!("a shared outbox parent must be rejected"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("outbox parent"), "{error}");

    assert_eq!(
        fs::read(&state_path).expect("read state after rejection"),
        state_before
    );
    assert!(!log_path.exists());
    assert_eq!(fs::read_dir(&shared).expect("shared parent").count(), 1);
    assert_eq!(delivery_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn state_change_probe_detects_durable_changes_only() {
    let source = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".to_string(),
        path: PathBuf::from("/watch-test/opencode/opencode.db"),
    };
    let mut state = ScanState::default();
    state.observe_sources(std::slice::from_ref(&source), 1_000);
    state.observe_sqlite_ingestion_cursor(&source, "part", 5_000, 1_000);

    let probe = StateChangeProbe::capture(&state);
    assert!(!probe.changed(&state));

    // Refreshing the observation timestamp for a known source is not durable.
    state.observe_sources(std::slice::from_ref(&source), 2_000);
    assert!(!probe.changed(&state));

    // Advancing a SQLite ingestion cursor is durable.
    state.observe_sqlite_ingestion_cursor(&source, "part", 6_000, 2_000);
    assert!(probe.changed(&state));

    // A newly observed source is durable.
    let probe = StateChangeProbe::capture(&state);
    let new_source = test_source("/watch-test/codex/sessions/session-b.jsonl");
    state.observe_sources(std::slice::from_ref(&new_source), 3_000);
    assert!(probe.changed(&state));

    // New fingerprints (emitted events / baseline contributions) are durable.
    let probe = StateChangeProbe::capture(&state);
    state
        .seen_source_fingerprints
        .insert("fingerprint".to_string());
    assert!(probe.changed(&state));

    // So is one that replaces another, as a total does, and leaves as many.
    for sequence in 1..=3 {
        let probe = StateChangeProbe::capture(&state);
        let mut units = crate::state::DistinctUnits::default();
        units.insert(sequence);
        let sessions = [Some("a".to_owned())].into();
        let keys = state.seen_detection_fingerprints.len();
        state.units_are_news("synthetic notice", &sessions, &units);
        let same = state.seen_detection_fingerprints.len() == keys;
        assert_eq!(same, sequence > 1);
        assert!(probe.changed(&state), "{sequence}");
    }

    // A new or changed install inventory snapshot is durable.
    let probe = StateChangeProbe::capture(&state);
    state.install_inventory = Some(InstallInventorySnapshot {
        observed_at_unix_ms: 4_000,
        hash: "hash-a".to_string(),
        agents: vec![],
    });
    assert!(probe.changed(&state));

    // An unchanged install inventory snapshot is not durable.
    let probe = StateChangeProbe::capture(&state);
    state.install_inventory = Some(InstallInventorySnapshot {
        observed_at_unix_ms: 4_000,
        hash: "hash-a".to_string(),
        agents: vec![],
    });
    assert!(!probe.changed(&state));

    // Changing the install inventory hash is durable.
    let probe = StateChangeProbe::capture(&state);
    state.install_inventory = Some(InstallInventorySnapshot {
        observed_at_unix_ms: 6_000,
        hash: "hash-b".to_string(),
        agents: vec![],
    });
    assert!(probe.changed(&state));
}
