//! `telltale scan` and `telltale watch` end to end. Shared fixtures and checks live here.

use super::*;

mod admission;
mod baselines;
mod config_and_paths;
mod dedup;
mod detections;
mod event_privacy;
mod experimental_clients;
mod fixture_roots;
mod heartbeat;
mod invocation;
mod large_sources;
mod mcp;
#[cfg(target_os = "linux")]
mod opencode_cursor;
mod opencode_relocation;
mod scan_unchanged;
mod selection;
mod source_failures;
mod summary;
#[cfg(target_os = "linux")]
mod sustained_process;
mod unsupported_formats;
mod watch_busy_lock;
#[cfg(target_os = "linux")]
mod watch_capacity;
mod watch_changed_only;
#[cfg(target_os = "linux")]
mod watch_durable;
mod watch_health;
mod watch_large_unchanged;
mod watch_process;
#[cfg(target_os = "linux")]
mod watch_soak;
mod watch_triggers;
#[cfg(target_os = "linux")]
mod workload;

use watch_process::*;

#[cfg(target_os = "linux")]
static WATCH_PROCESS_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

const UC001_POSITIVE: &str =
    include_str!("../../fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl");

const MALFORMED_SOURCE: &str = include_str!("../../fixtures/rule_samples/malformed-source.jsonl");

#[track_caller]
fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Every event in a JSONL log. A missing log or a non-JSON record panics.
#[track_caller]
fn log_events(log: &Path) -> Vec<Value> {
    fs::read_to_string(log)
        .expect("event log")
        .lines()
        .map(|line| serde_json::from_str(line).expect("event json"))
        .collect()
}

/// Keeps the opt-in load tests, which measure time and resources, from
/// overlapping. Other watch tests own their stores and wait on the ready line.
#[cfg(target_os = "linux")]
fn watch_process_guard() -> std::sync::MutexGuard<'static, ()> {
    WATCH_PROCESS_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn assert_source_processing_accounting(summary: &Value) {
    let source_processing = &summary["source_processing"];
    assert_eq!(
        source_processing["selected_source_count"].as_u64().unwrap(),
        source_processing["parse_success_source_count"]
            .as_u64()
            .unwrap()
            + source_processing["parse_error_source_count"]
                .as_u64()
                .unwrap()
    );
    assert!(
        source_processing["empty_source_count"].as_u64().unwrap()
            <= source_processing["parse_success_source_count"]
                .as_u64()
                .unwrap()
    );
    let record_kind_counts = source_processing["record_kind_counts"]
        .as_object()
        .expect("record kind counts");
    let mut keys = record_kind_counts
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "assistant_message",
            "other",
            "session_meta",
            "tool_call",
            "tool_result",
            "user_message",
        ]
    );
    let parsed_record_count = source_processing["parsed_record_count"].as_u64().unwrap();
    assert_eq!(
        parsed_record_count,
        record_kind_counts
            .values()
            .map(|count| count.as_u64().unwrap())
            .sum::<u64>()
    );
    assert!(record_kind_counts["user_message"].as_u64().unwrap() > 0);
    assert!(record_kind_counts["tool_call"].as_u64().unwrap() > 0);
}

fn assert_detection_flow_accounting(summary: &Value, emitted: u64, deduplicated: u64) {
    let detection_flow = &summary["detection_flow"];
    assert_eq!(
        detection_flow["effective_detection_candidate_count"],
        Value::from(emitted + deduplicated)
    );
    assert_eq!(
        detection_flow["state_deduplicated_detection_count"],
        Value::from(deduplicated)
    );
    assert_eq!(
        detection_flow["emitted_detection_count"],
        Value::from(emitted)
    );
    assert!(detection_flow["matched_rule_id_count"].as_u64().unwrap() > 0);
    assert_eq!(detection_flow["allowlist_marked_detection_count"], 0);
    assert_eq!(
        detection_flow["policy_match_accounting"]["status"],
        "not_applicable"
    );
    for field in [
        "pre_policy_detection_candidate_count",
        "fully_filtered_detection_candidate_count",
        "filtered_rule_id_count",
    ] {
        assert!(
            detection_flow["policy_match_accounting"][field].is_null(),
            "{field} should be unavailable"
        );
    }
}

fn assert_runtime_snapshot(summary: &Value) {
    let executable = Path::new(env!("CARGO_BIN_EXE_telltale"));
    let mut file = fs::File::open(executable).expect("open invoked executable");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .expect("read invoked executable");
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    assert_eq!(
        summary["runtime"]["package_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        summary["runtime"]["build_git_hash"],
        env!("TELLTALE_GIT_HASH")
    );
    assert_eq!(
        summary["runtime"]["executable"]["observation_status"],
        "complete"
    );
    assert_eq!(
        summary["runtime"]["executable"]["path_hash"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        summary["runtime"]["executable"]["path_hash"],
        path_hash(executable)
    );
    assert_eq!(
        summary["runtime"]["executable"]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(
        summary["runtime"]["executable"]["sha256"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    assert_eq!(
        summary["runtime"]["executable"]["sha256"],
        hex::encode(hasher.finalize())
    );
}

/// Runs one successful `scan --once` over the fixture corpus against the given
/// log and state files and returns its summary.
#[track_caller]
fn run_fixture_scan(log_path: &Path, state_path: &Path, extra: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--root",
            "tests/fixtures/session_stores",
        ])
        .args(extra)
        .arg("--log-path")
        .arg(log_path)
        .arg("--state-path")
        .arg(state_path)
        .output()
        .expect("run telltale");
    assert_success(&output);
    serde_json::from_slice(&output.stdout).expect("summary json")
}

struct FixtureScan {
    summary: Value,
    events: Vec<Value>,
}

// Cache one immutable first scan, so independently runnable checks share fresh-state output.
fn fixture_scan() -> &'static FixtureScan {
    static SCAN: std::sync::OnceLock<FixtureScan> = std::sync::OnceLock::new();
    SCAN.get_or_init(|| {
        let temp = tempdir().expect("tempdir");
        let log_path = temp.path().join("telltale-events.jsonl");
        let state_path = temp.path().join("telltale-state.json");
        let summary = run_fixture_scan(&log_path, &state_path, &[]);
        FixtureScan {
            summary,
            events: log_events(&log_path),
        }
    })
}

fn relocated_opencode_command(home: &Path, work: &Path, subcommand: &str) -> Command {
    let mut command = isolated_session_store_command(home, work, subcommand);
    command.args(["--client", "opencode"]);
    command
}

fn isolated_session_store_command(home: &Path, work: &Path, subcommand: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_clear()
        .current_dir(work)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .arg(subcommand)
        .args(["--no-local-config", "--install-inventory-disabled"])
        .arg("--state-path")
        .arg(work.join("state.json"))
        .arg("--log-path")
        .arg(work.join("events.jsonl"));
    if subcommand == "scan" {
        command.arg("--once");
    }
    for key in ["PATH", "SystemRoot", "windir"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

fn scan_status(log_path: &Path, state_path: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("status")
        .arg("--log-path")
        .arg(log_path)
        .arg("--state-path")
        .arg(state_path)
        .output()
        .expect("run telltale status");
    assert_success(&output);
    serde_json::from_slice(&output.stdout).expect("status json")
}

fn warning_codes(summary: &Value) -> Vec<String> {
    summary["diagnostic_warnings"]
        .as_array()
        .expect("diagnostic warnings")
        .iter()
        .map(|warning| warning["code"].as_str().expect("code").to_string())
        .collect()
}

fn admission_settings(config_root: &Path, max_source_bytes: Option<u64>) {
    let dir = config_root.join("settings.d");
    fs::create_dir_all(&dir).expect("settings dir");
    let path = dir.join("50-admission.yaml");
    match max_source_bytes {
        Some(bytes) => fs::write(
            &path,
            format!("version: 1\nscan: {{max_source_bytes: {bytes}}}\n"),
        )
        .expect("settings file"),
        None => fs::remove_file(&path).expect("remove admission settings"),
    }
}

fn unix_ms() -> u64 {
    u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .expect("unix ms")
}

fn source_failure_scan(root: &Path, log_path: &Path, state_path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .env_remove("CODEX_HOME")
        .env_remove("OPENCODE_DB")
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--no-local-config",
            "--install-inventory-disabled",
            "--root",
        ])
        .arg(root)
        .arg("--log-path")
        .arg(log_path)
        .arg("--state-path")
        .arg(state_path);
    command
}
