use super::*;
use crate::cli::scan::watch::LargeSources;
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Large sources that a scan was stopped before are said to wait: it covered
/// a part of the sources, also when there is no other.
#[test]
fn a_scan_stopped_before_a_large_source_says_that_it_waits() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join(".claude/projects/demo");
    std::fs::create_dir_all(&project).unwrap();
    // Never read, so nothing needs to be in it.
    let large = std::fs::File::create(project.join("large.jsonl")).unwrap();
    large.set_len(129 * 1024 * 1024).unwrap();
    let sinks = crate::sink::SinkSet::new();
    let value = serde_json::json!({});
    let discovery_root = crate::discovery::DiscoveryRoot::from(directory.path());
    let stopped = Arc::new(AtomicBool::new(true));
    let large_sources = RefCell::new(LargeSources::new(stopped));
    let config = ScanConfig {
        history: false,
        execution: ScanExecutionConfig {
            risk_thresholds: Default::default(),
            root: directory.path(),
            discovery_root: &discovery_root,
            log_path: &directory.path().join("events.jsonl"),
            sinks: &sinks,
            state_path: &directory.path().join("state.json"),
            dry_run: true,
            emit_activity: false,
            emit_session_risk_summary: false,
            allow_fixtures: true,
            rules: &RuleInputs::default(),
            allowlist_path: None,
            baseline_deviation_scoring: false,
            clients: &[ClientId::Claude],
            project_config_paths: &[],
            install_inventory_interval_seconds: None,
            health_heartbeat_interval_seconds: None,
            process_chain: None,
            operational_alerts: Default::default(),
            max_source_bytes: None,
            summary: SummaryForm::Full,
            runtime: &value,
            effective_configuration: &value,
            tokenization: None,
        },
        backfill: false,
        rebuild_baselines: false,
        max_sources: None,
        diagnostics: None,
        large_sources: Some(&large_sources),
    };
    let mut recorder = ScanRecorder::disabled();
    let policy = StateSavePolicy::OnChange;
    for small in [false, true] {
        if small {
            let line = r#"{"type":"user","sessionId":"s","message":{"role":"user","content":"a"}}"#;
            std::fs::write(project.join("small.jsonl"), format!("{line}\n")).unwrap();
        }
        let report = parts::run_parts(config, ScanTargets::Full, policy, &mut recorder).unwrap();
        let processing = &report.source_processing;
        assert_eq!(processing.selected_source_count, usize::from(small));
        assert_eq!(processing.waiting_large_source_count, 1);
        assert_eq!(processing.selected_source_coverage(), "partial");
    }
}
