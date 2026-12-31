use super::*;

fn codex_store(root: &Path) {
    let sessions = root.join("codex/sessions/2026/04");
    fs::create_dir_all(&sessions).expect("codex sessions dir");
    fs::write(
        sessions.join("uc001-positive.jsonl"),
        include_str!(
            "../../tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl"
        ),
    )
    .expect("uc001 fixture");
}

fn settings_file(config_root: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let dir = config_root.join("settings.d");
    fs::create_dir_all(&dir).expect("settings dir");
    let path = dir.join(name);
    fs::write(&path, text).expect("settings file");
    path
}

fn telltale(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command.env_clear().env("HOME", home);
    command
}

/// A relative XDG base directory is ignored, as its specification says: it
/// would make the directory a command runs in, such as a cloned repository,
/// the user's configuration, state or session store.
#[test]
fn a_relative_xdg_directory_is_ignored_with_a_word_about_it() {
    let temp = tempdir().expect("tempdir");
    let (home, project) = (temp.path().join("home"), temp.path().join("project"));
    let policies = project.join("nested/telltale/policies.d");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&policies).expect("policies");
    fs::write(policies.join("p.yaml"), "enabled_categories: [none]\n").expect("policy");

    let run = |args: &[&str]| {
        let output = telltale(&home)
            .args(args)
            .env("XDG_CONFIG_HOME", "nested")
            .env("XDG_STATE_HOME", "nested-state")
            .env("XDG_DATA_HOME", "nested-data")
            .current_dir(&project)
            .output()
            .expect("run telltale");
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.stdout, stderr)
    };
    let (stdout, stderr) = run(&["config", "validate"]);
    let validated: serde_json::Value = serde_json::from_slice(&stdout).expect("JSON");
    assert!(
        validated["rule_count"].as_u64().expect("count") > 0,
        "{validated}"
    );
    assert_eq!(validated["policy_path"], serde_json::Value::Null);
    let told = "XDG_CONFIG_HOME is not an absolute path and is ignored";
    assert_eq!(stderr.matches(told).count(), 1, "{stderr}");

    let (_, stderr) = run(&["scan", "--once"]);
    for name in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"] {
        assert_eq!(stderr.matches(name).count(), 1, "{name}: {stderr}");
    }
    let entries = fs::read_dir(&project).expect("project").count();
    assert_eq!(entries, 1, "a scan writes nothing into the project");
}

#[test]
fn deployed_settings_drive_scan_and_report_each_origin() {
    let temp = tempdir().expect("tempdir");
    let stores = temp.path().join("session_stores");
    codex_store(&stores);
    let config_root = temp.path().join("config");
    let deployed = settings_file(
        &config_root,
        "10-deployed.yaml",
        "version: 1\nrisk_thresholds: {low: 1, medium: 1, high: 1, critical: 1}\ninstall_inventory: {enabled: false}\nevents: {emit_activity: true}\n",
    );
    let log_path = temp.path().join("events.jsonl");

    let output = telltale(temp.path())
        .env("TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS", "7")
        .args(["scan", "--once", "--allow-fixtures", "--client", "codex"])
        .arg("--config-dir")
        .arg(&config_root)
        .arg("--root")
        .arg(&stores)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .args(["--log-rotate-keep", "2"])
        .output()
        .expect("run telltale scan");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let events = fs::read_to_string(&log_path)
        .expect("event log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
        .collect::<Vec<_>>();
    let detection = events
        .iter()
        .find(|event| event["event_type"] == "detection")
        .expect("detection event");
    assert_eq!(detection["severity"], "critical");
    assert!(
        !events
            .iter()
            .any(|event| event["event_type"] == "install_inventory")
    );
    assert!(events.iter().any(|event| event["event_type"] == "activity"));

    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    let settings = &summary["effective_configuration"]["settings"];
    assert_eq!(
        settings["risk_thresholds.high"],
        serde_json::json!({
            "value": 1,
            "default": 70,
            "origin": "settings_file",
            "source": path_hash(&deployed),
        })
    );
    assert_eq!(settings["install_inventory.enabled"]["value"], false);
    assert_eq!(
        settings["operational_alerts.max_scanner_errors"]["source"],
        "TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS"
    );
    assert_eq!(settings["log_rotation.keep"]["source"], "--log-rotate-keep");
    assert_eq!(settings["rules.community"]["origin"], "default");
    assert_eq!(settings["events.emit_activity"]["origin"], "settings_file");

    // Provenance represents what the deployed file enables.
    let output = telltale(temp.path())
        .args(["config", "provenance", "--config-dir"])
        .arg(&config_root)
        .output()
        .expect("run telltale config provenance");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: Value = serde_json::from_slice(&output.stdout).expect("provenance json");
    assert_eq!(manifest["features"]["emit_activity"], true);
    assert_eq!(manifest["features"]["install_inventory"], false);
}

#[test]
fn documented_settings_file_sets_every_key_to_its_default() {
    // Windows checkouts may convert the guide to CRLF.
    let install = fs::read_to_string("docs/install.md")
        .expect("install docs")
        .replace("\r\n", "\n");
    let block = install
        .split("### Operational settings")
        .nth(1)
        .and_then(|section| section.split("```yaml\n").nth(1))
        .and_then(|rest| rest.split("```").next())
        .expect("documented settings block");
    let temp = tempdir().expect("tempdir");
    let config_root = temp.path().join("config");
    settings_file(&config_root, "settings.yaml", block);

    let output = telltale(temp.path())
        .args(["config", "show", "--config-dir"])
        .arg(&config_root)
        .output()
        .expect("run telltale config show");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let shown: Value = serde_json::from_slice(&output.stdout).expect("config show json");
    for (key, entry) in shown["settings"].as_object().expect("settings") {
        // A setting with no default value is documented as a commented line.
        if entry["default"].is_null() {
            let leaf = key.rsplit('.').next().unwrap();
            let placeholder = match key.as_str() {
                "scan.max_source_bytes" => "bytes",
                "hooks.thresholds.session_ask" | "hooks.thresholds.session_deny" => "score",
                _ => "path",
            };
            assert!(
                block.contains(&format!("# {leaf}: <{placeholder}>")),
                "{key} is undocumented"
            );
            continue;
        }
        // Its default follows `tamper_prevention`, with which the one shown is invalid.
        if key == "hooks.harness_protection" {
            assert!(block.contains("# harness_protection: monitor "));
            assert_eq!(entry["origin"], "default", "{key}");
            continue;
        }
        assert_eq!(entry["origin"], "settings_file", "{key} is undocumented");
        assert_eq!(entry["value"], entry["default"], "{key}");
    }
}

#[test]
fn invalid_setting_fails_before_any_output_and_names_only_the_variable() {
    let temp = tempdir().expect("tempdir");
    let stores = temp.path().join("session_stores");
    codex_store(&stores);
    let log_path = temp.path().join("events.jsonl");

    let output = telltale(temp.path())
        .env("TELLTALE_LOG_ROTATE_KEEP", "many-CONTROLLED")
        .args(["scan", "--once", "--allow-fixtures", "--no-local-config"])
        .arg("--root")
        .arg(&stores)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .expect("run telltale scan");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid TELLTALE_LOG_ROTATE_KEEP"),
        "{stderr}"
    );
    assert!(!stderr.contains("CONTROLLED"), "{stderr}");
    assert!(!log_path.exists());

    // Provenance keeps its other errors private but still names the variable.
    let output = telltale(temp.path())
        .env("TELLTALE_RISK_THRESHOLD_HIGH", "high-CONTROLLED")
        .args(["config", "provenance", "--no-local-config"])
        .output()
        .expect("run telltale config provenance");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid TELLTALE_RISK_THRESHOLD_HIGH"),
        "{stderr}"
    );
    assert!(!stderr.contains("CONTROLLED"), "{stderr}");

    let config_root = temp.path().join("config");
    settings_file(
        &config_root,
        "bad.yaml",
        "version: 1\nlog_rotation: {copies: 2}\n",
    );
    let output = telltale(temp.path())
        .args(["config", "validate", "--config-dir"])
        .arg(&config_root)
        .output()
        .expect("run telltale config validate");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown field `copies`"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A misspelled key under `hooks.tamper_prevention` is refused, not read as
/// "off".
#[cfg(feature = "hooks")]
#[test]
fn an_unknown_key_under_tamper_prevention_is_invalid() {
    let temp = tempdir().expect("tempdir");
    let config_root = temp.path().join("config");
    settings_file(
        &config_root,
        "hooks.yaml",
        "version: 1\nhooks: {tamper_prevention: {enable: true}}\n",
    );
    let output = telltale(temp.path())
        .args(["config", "validate", "--config-dir"])
        .arg(&config_root)
        .output()
        .expect("run telltale config validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown field `enable`"), "{stderr}");
}

/// `hooks.harness_protection` is shown as the level in effect: unset, it follows tamper
/// prevention. A value a file sets is shown as set.
#[cfg(feature = "hooks")]
#[test]
fn harness_protection_is_shown_as_the_level_in_effect() {
    for (hooks, value, origin) in [
        ("{mode: enforce}", "monitor", "default"),
        ("{tamper_prevention: {enabled: true}}", "strict", "default"),
        (
            "{harness_protection: standard}",
            "standard",
            "settings_file",
        ),
    ] {
        let temp = tempdir().expect("tempdir");
        let config_root = temp.path().join("config");
        settings_file(
            &config_root,
            "hooks.yaml",
            &format!("version: 1\nhooks: {hooks}\n"),
        );
        let output = telltale(temp.path())
            .args(["config", "show", "--config-dir"])
            .arg(&config_root)
            .output()
            .expect("run telltale config show");
        let shown: Value = serde_json::from_slice(&output.stdout).expect("config show json");
        let setting = &shown["settings"]["hooks.harness_protection"];
        assert_eq!(setting["value"], value, "{hooks}");
        assert_eq!(setting["origin"], origin, "{hooks}");
    }
}

/// `hooks.ask` takes `human` or `model`, defaults to `human`, and is shown
/// by `config show` with its origin. Any other value is refused, not read as
/// the default.
#[cfg(feature = "hooks")]
#[test]
fn the_ask_route_is_a_setting_with_two_values() {
    let show = |text: Option<&str>| {
        let temp = tempdir().expect("tempdir");
        let config_root = temp.path().join("config");
        fs::create_dir_all(&config_root).expect("config root");
        if let Some(text) = text {
            settings_file(&config_root, "hooks.yaml", text);
        }
        let output = telltale(temp.path())
            .args(["config", "show", "--config-dir"])
            .arg(&config_root)
            .output()
            .expect("run telltale config show");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let shown = serde_json::from_slice::<Value>(&output.stdout).unwrap_or(Value::Null);
        (output.status.success(), shown, stderr)
    };

    let (ok, shown, stderr) = show(None);
    assert!(ok, "{stderr}");
    let ask = &shown["settings"]["hooks.ask"];
    assert_eq!(ask["value"], "human");
    assert_eq!(ask["default"], "human");
    assert_eq!(ask["origin"], "default");

    let (ok, shown, stderr) = show(Some("version: 1\nhooks: {ask: model}\n"));
    assert!(ok, "{stderr}");
    let ask = &shown["settings"]["hooks.ask"];
    assert_eq!(ask["value"], "model");
    assert_eq!(ask["default"], "human");
    assert_eq!(ask["origin"], "settings_file");

    let (ok, _, stderr) = show(Some("version: 1\nhooks: {ask: user}\n"));
    assert!(!ok);
    assert!(stderr.contains("unknown variant `user`"), "{stderr}");
}

/// `hooks.grants`: off and covering asks and denies by default, both values
/// of `covers`, and anything else under it is invalid configuration.
#[cfg(feature = "hooks")]
#[test]
fn grants_are_a_setting_off_by_default() {
    let show = |text: Option<&str>| {
        let temp = tempdir().expect("tempdir");
        let config_root = temp.path().join("config");
        fs::create_dir_all(&config_root).expect("config root");
        if let Some(text) = text {
            settings_file(&config_root, "hooks.yaml", text);
        }
        let output = telltale(temp.path())
            .args(["config", "show", "--config-dir"])
            .arg(&config_root)
            .output()
            .expect("run telltale config show");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let shown = serde_json::from_slice::<Value>(&output.stdout).unwrap_or(Value::Null);
        (output.status.success(), shown, stderr)
    };

    let (ok, shown, stderr) = show(None);
    assert!(ok, "{stderr}");
    let enabled = &shown["settings"]["hooks.grants.enabled"];
    assert_eq!(enabled["value"], false);
    assert_eq!(enabled["default"], false);
    assert_eq!(enabled["origin"], "default");
    let covers = &shown["settings"]["hooks.grants.covers"];
    assert_eq!(covers["value"], "ask_and_deny");
    assert_eq!(covers["default"], "ask_and_deny");
    assert_eq!(covers["origin"], "default");

    for value in ["ask", "ask_and_deny"] {
        let (ok, shown, stderr) = show(Some(&format!(
            "version: 1\nhooks: {{grants: {{enabled: true, covers: {value}}}}}\n"
        )));
        assert!(ok, "{stderr}");
        let enabled = &shown["settings"]["hooks.grants.enabled"];
        assert_eq!(enabled["value"], true);
        assert_eq!(enabled["origin"], "settings_file");
        let covers = &shown["settings"]["hooks.grants.covers"];
        assert_eq!(covers["value"], value);
        assert_eq!(covers["origin"], "settings_file");
    }

    let (ok, _, stderr) = show(Some(
        "version: 1\nhooks: {grants: {enabled: true, scope: all}}\n",
    ));
    assert!(!ok);
    assert!(stderr.contains("unknown field `scope`"), "{stderr}");
    let (ok, _, stderr) = show(Some("version: 1\nhooks: {grants: {covers: deny}}\n"));
    assert!(!ok);
    assert!(stderr.contains("unknown variant `deny`"), "{stderr}");
}

#[test]
fn config_show_explains_files_environment_and_defaults() {
    let temp = tempdir().expect("tempdir");
    let vendor_root = temp.path().join("vendor");
    let local_root = temp.path().join("local");
    // The same file name in two roots stays distinguishable.
    let vendor = settings_file(
        &vendor_root,
        "50-settings.yaml",
        "version: 1\nlog_rotation: {keep: 2}\nrules: {community: false}\nhooks: {mode: enforce, tamper_prevention: {enabled: true}, thresholds: {time_windows: [{seconds: 30, ask: 10, deny: 20}], command_windows: [{commands: 4, ask: 11, deny: 22}]}}\n",
    );
    let local = settings_file(
        &local_root,
        "50-settings.yaml",
        "version: 1\nlog_rotation: {keep: 3}\nhooks: {tamper_prevention: {enabled: false}, thresholds: {command_windows: []}}\n",
    );

    let show = |args: &[&str]| -> Value {
        let output = telltale(temp.path())
            .env("TELLTALE_RISK_THRESHOLD_CRITICAL", "95")
            .args(["config", "show"])
            .args(args)
            .output()
            .expect("run telltale config show");
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("config show json")
    };

    let vendor_root_arg = vendor_root.to_string_lossy().into_owned();
    let local_root_arg = local_root.to_string_lossy().into_owned();
    let shown = show(&[
        "--config-dir",
        &vendor_root_arg,
        "--config-dir",
        &local_root_arg,
    ]);
    let files = shown["files"].as_array().expect("files");
    assert_eq!(
        files
            .iter()
            .map(|file| file["path_hash"].clone())
            .collect::<Vec<_>>(),
        [path_hash(&vendor), path_hash(&local)]
    );
    let settings = &shown["settings"];
    assert_eq!(settings["log_rotation.keep"]["value"], 3);
    assert_eq!(settings["log_rotation.keep"]["origin"], "settings_file");
    assert_eq!(settings["log_rotation.keep"]["source"], path_hash(&local));
    assert_eq!(settings["rules.community"]["value"], false);
    assert_eq!(settings["rules.community"]["source"], path_hash(&vendor));
    // A build without hooks accepts the section and ignores it.
    if cfg!(feature = "hooks") {
        assert_eq!(settings["hooks.mode"]["value"], "enforce");
        assert_eq!(settings["hooks.mode"]["default"], "observe");
        assert_eq!(settings["hooks.mode"]["source"], path_hash(&vendor));
        // A later root decides a key both set, for this setting as for any.
        let lock = &settings["hooks.tamper_prevention.enabled"];
        assert_eq!(lock["value"], false);
        assert_eq!(lock["default"], false);
        assert_eq!(lock["origin"], "settings_file");
        assert_eq!(lock["source"], path_hash(&local));
        // Window lists are shown whole; a later empty list turns its kind off.
        let time = &settings["hooks.thresholds.time_windows"];
        assert_eq!(
            time["value"],
            serde_json::json!([{"seconds": 30, "ask": 10, "deny": 20}])
        );
        assert_eq!(
            time["default"],
            serde_json::json!([
                {"seconds": 60, "ask": 100, "deny": 200},
                {"seconds": 300, "ask": 150, "deny": 300}
            ])
        );
        assert_eq!(time["source"], path_hash(&vendor));
        let commands = &settings["hooks.thresholds.command_windows"];
        assert_eq!(commands["value"], serde_json::json!([]));
        assert_eq!(commands["source"], path_hash(&local));
        assert!(settings["hooks.thresholds.session_ask"]["default"].is_null());
        assert!(settings["hooks.thresholds.session_deny"]["default"].is_null());
        let vendor_only = show(&["--config-dir", &vendor_root_arg]);
        let lock = &vendor_only["settings"]["hooks.tamper_prevention.enabled"];
        assert_eq!(lock["value"], true);
        assert_eq!(lock["source"], path_hash(&vendor));
    } else {
        assert!(settings.get("hooks.mode").is_none());
    }
    assert_eq!(settings["risk_thresholds.critical"]["value"], 95);
    assert_eq!(
        settings["risk_thresholds.critical"]["origin"],
        "environment"
    );
    assert_eq!(settings["risk_thresholds.low"]["origin"], "default");

    let without_files = show(&["--no-local-config"]);
    assert_eq!(without_files["files"], serde_json::json!([]));
    assert_eq!(
        without_files["settings"]["log_rotation.keep"]["origin"],
        "default"
    );
    assert_eq!(without_files["settings"]["rules.community"]["value"], true);
}

#[test]
fn an_out_of_range_admission_limit_fails_scan_and_watch_before_output() {
    let temp = tempdir().expect("tempdir");
    let stores = temp.path().join("session_stores");
    codex_store(&stores);
    let config_root = temp.path().join("config");
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    for value in ["0", "1073741825"] {
        settings_file(
            &config_root,
            "50-admission.yaml",
            &format!("version: 1\nscan: {{max_source_bytes: {value}}}\n"),
        );
        for command in [
            vec!["config", "validate"],
            vec!["scan", "--once", "--allow-fixtures"],
            vec!["watch", "--iterations", "1", "--allow-fixtures"],
        ] {
            let output = telltale(temp.path())
                .args(&command)
                .arg("--config-dir")
                .arg(&config_root)
                .args(if command[0] == "config" {
                    vec![]
                } else {
                    vec![
                        "--root".into(),
                        stores.clone().into_os_string(),
                        "--log-path".into(),
                        log_path.clone().into_os_string(),
                        "--state-path".into(),
                        state_path.clone().into_os_string(),
                    ]
                })
                .output()
                .expect("run telltale");
            assert!(!output.status.success(), "{command:?} accepted {value}");
            assert!(output.stdout.is_empty(), "{command:?} wrote stdout");
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).trim_end(),
                format!(
                    "invalid scan.max_source_bytes: {value} (settings file settings.d{}50-admission.yaml); \
                     expected 1 to 1073741824 bytes, or unset for no admission limit",
                    std::path::MAIN_SEPARATOR
                ),
                "{command:?}"
            );
            assert!(!log_path.exists() && !state_path.exists(), "{command:?}");
        }
    }
}

#[test]
fn unordered_risk_thresholds_fail_every_consumer_before_output() {
    let temp = tempdir().expect("tempdir");
    let stores = temp.path().join("session_stores");
    codex_store(&stores);
    let config_root = temp.path().join("config");
    let unordered = "version: 1\nrisk_thresholds: {low: 90, medium: 50, high: 10, critical: 5}\n";
    settings_file(&config_root, "50-unordered.yaml", unordered);
    // `export --correlate` reads only the default roots.
    settings_file(
        &temp.path().join(".config/telltale"),
        "50-unordered.yaml",
        unordered,
    );
    let log_path = temp.path().join("events.jsonl");
    let state_path = temp.path().join("state.json");
    let config_dir = config_root.to_string_lossy().into_owned();
    let root = stores.to_string_lossy().into_owned();
    let log = log_path.to_string_lossy().into_owned();
    let state = state_path.to_string_lossy().into_owned();
    let runtime = [
        "--allow-fixtures",
        "--config-dir",
        &config_dir,
        "--root",
        &root,
        "--log-path",
        &log,
        "--state-path",
        &state,
    ];

    let mut commands: Vec<Vec<&str>> = vec![
        vec!["config", "validate", "--config-dir", &config_dir],
        vec!["config", "show", "--config-dir", &config_dir],
        vec!["config", "provenance", "--config-dir", &config_dir],
        vec!["rules", "validate", "--config-dir", &config_dir],
        vec!["export", "--correlate", "--log-path", &log],
    ];
    commands.push([&["scan", "--once"][..], &runtime].concat());
    commands.push([&["watch", "--iterations", "1"][..], &runtime].concat());
    for args in commands {
        let output = telltale(temp.path())
            .args(&args)
            .output()
            .expect("run telltale");
        assert!(
            !output.status.success(),
            "{args:?} accepted unordered thresholds"
        );
        assert!(output.stdout.is_empty(), "{args:?} wrote stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Provenance keeps file-derived errors private.
        if args[1] != "provenance" {
            assert_eq!(
                stderr.trim_end(),
                format!(
                    "invalid risk thresholds: low=90 ({file}) is above medium=50 ({file}); \
                     expected low <= medium <= high <= critical",
                    file = format_args!(
                        "settings file settings.d{}50-unordered.yaml",
                        std::path::MAIN_SEPARATOR
                    )
                ),
                "{args:?}"
            );
        }
        assert!(!log_path.exists() && !state_path.exists(), "{args:?}");
    }

    // A valid file inverted by the environment fails the same way, and the
    // same environment still applies with --no-local-config.
    let ordered_root = temp.path().join("ordered");
    settings_file(
        &ordered_root,
        "10-ordered.yaml",
        "version: 1\nrisk_thresholds: {low: 10, medium: 20, high: 30, critical: 40}\n",
    );
    let ordered_dir = ordered_root.to_string_lossy().into_owned();
    for local in [
        vec!["--config-dir", ordered_dir.as_str()],
        vec!["--no-local-config"],
    ] {
        let output = telltale(temp.path())
            .env("TELLTALE_RISK_THRESHOLD_HIGH", "60")
            .env("TELLTALE_RISK_THRESHOLD_CRITICAL", "55")
            .args(["scan", "--once", "--allow-fixtures"])
            .args(&local)
            .args(["--root", &root, "--log-path", &log, "--state-path", &state])
            .output()
            .expect("run telltale scan");
        assert!(!output.status.success(), "{local:?}");
        assert!(output.stdout.is_empty(), "{local:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "high=60 (TELLTALE_RISK_THRESHOLD_HIGH) is above \
                 critical=55 (TELLTALE_RISK_THRESHOLD_CRITICAL)"
            ),
            "{local:?}: {stderr}"
        );
        assert!(!log_path.exists() && !state_path.exists());
    }
}

/// Detection events of one `scan --once` over the fixture and a session
/// holding a synthetic credential, without the fields each run restamps.
fn tokenization_scan(temp: &Path, config_root: &Path, run: &str) -> (Vec<Value>, Value) {
    let stores = temp.join("stores");
    codex_store(&stores);
    let sessions = stores.join("codex/sessions/2026/04");
    fs::write(
        sessions.join("credential.jsonl"),
        concat!(
            r#"{"type":"session_meta","session_id":"credential","timestamp":"2026-04-03T00:00:00Z","payload":{"source":"cli","model_provider":"fixture-provider","model":"fixture-model"}}"#,
            "\n",
            r#"{"type":"event_msg","timestamp":"2026-04-03T00:00:01Z","payload":{"type":"tool_call","tool_name":"bash","command":"export GH_TOKEN=ghp_Q7xK2mN9pR4sT6vW8yZ1aB3cD5eF7gH9jK2L"}}"#,
            "\n",
        ),
    )
    .expect("credential session");
    let log_path = temp.join(format!("events-{run}.jsonl"));
    let output = telltale(temp)
        .args(["scan", "--once", "--allow-fixtures", "--client", "codex"])
        .arg("--config-dir")
        .arg(config_root)
        .arg("--root")
        .arg(&stores)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.join(format!("state-{run}.json")))
        .output()
        .expect("run telltale scan");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let detections = fs::read_to_string(&log_path)
        .expect("event log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("event json"))
        .filter(|event| event["event_type"] == "detection")
        .map(|mut event| {
            let object = event.as_object_mut().expect("event object");
            for key in ["timestamp", "observed_at", "ingested_at", "event_id"] {
                object.remove(key);
            }
            event
        })
        .collect::<Vec<_>>();
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary json");
    (
        detections,
        summary["effective_configuration"]["settings"].clone(),
    )
}

#[test]
fn tokenization_absent_or_disabled_scans_exactly_as_before_and_enabled_keeps_rules() {
    let temp = tempdir().expect("tempdir");
    let absent = temp.path().join("absent");
    fs::create_dir_all(&absent).expect("config root");
    let disabled = temp.path().join("disabled");
    settings_file(
        &disabled,
        "50-tokenization.yaml",
        "version: 1\ntokenization: {enabled: false}\n",
    );
    let enabled = temp.path().join("enabled");
    settings_file(
        &enabled,
        "50-tokenization.yaml",
        "version: 1\ntokenization: {enabled: true}\n",
    );
    let (before, before_settings) = tokenization_scan(temp.path(), &absent, "absent");
    let (off, _) = tokenization_scan(temp.path(), &disabled, "disabled");
    let (on, on_settings) = tokenization_scan(temp.path(), &enabled, "enabled");
    assert!(before.iter().any(|event| {
        event["rule_ids"]
            .to_string()
            .contains("credential.api_key.pattern")
    }));
    assert!(off == before, "enabled: false changes nothing");
    assert!(before_settings.get("tokenization.enabled").is_none());
    assert_eq!(on_settings["tokenization.enabled"]["value"], true);
    let decisions = |events: &[Value]| {
        events
            .iter()
            .map(|event| (event["rule_ids"].clone(), event["risk_score"].clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(decisions(&on), decisions(&before));
    let text = serde_json::to_string(&on).expect("events");
    assert!(!text.contains("Q7xK2mN9pR4sT6vW8yZ1"));
    assert!(!text.chars().any(|c| ('\u{FDD0}'..='\u{FDEF}').contains(&c)));
}

#[test]
fn a_tokenization_pattern_bound_to_an_unknown_rule_fails_scan_before_output() {
    for (patterns, expected) in [
        (
            "    - {id: org.employee_id, pattern: 'SECRET-SHAPE-[0-9]+', rules: [synthetic.not.enabled]}\n",
            "unknown_rule, pattern 0, rule 0",
        ),
        // An unbound pattern before it keeps the failing pattern's position.
        (
            "    - {id: org.unbound, pattern: 'SECRET-SHAPE-A[0-9]+'}\n    - {id: org.employee_id, pattern: 'SECRET-SHAPE-[0-9]+', rules: [synthetic.not.enabled]}\n",
            "unknown_rule, pattern 1, rule 0",
        ),
    ] {
        unknown_rule_fails_scan(patterns, expected);
    }
}

fn unknown_rule_fails_scan(patterns: &str, expected: &str) {
    let temp = tempdir().expect("tempdir");
    let stores = temp.path().join("stores");
    codex_store(&stores);
    let config_root = temp.path().join("config");
    settings_file(
        &config_root,
        "50-tokenization.yaml",
        &format!("version: 1\ntokenization:\n  enabled: true\n  patterns:\n{patterns}"),
    );
    let log_path = temp.path().join("events.jsonl");
    let output = telltale(temp.path())
        .args(["scan", "--once", "--allow-fixtures", "--client", "codex"])
        .arg("--config-dir")
        .arg(&config_root)
        .arg("--root")
        .arg(&stores)
        .arg("--log-path")
        .arg(&log_path)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .expect("run telltale scan");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{stderr}");
    assert!(!stderr.contains("SECRET-SHAPE"), "{stderr}");
    assert!(!log_path.exists(), "no output before the error");

    // The preflight compiles as the scan does and says the same.
    let validate = telltale(temp.path())
        .args(["config", "validate", "--config-dir"])
        .arg(&config_root)
        .output()
        .expect("run telltale config validate");
    assert!(!validate.status.success());
    assert_eq!(String::from_utf8_lossy(&validate.stderr), stderr);
}
