use tempfile::tempdir;

use super::super::outbox::CapacityLimits;
use super::super::{
    EventSink, LocalJsonlSink, RotationConfig, SinkSet, durable_health_json_from_path,
};
use crate::event::{HealthEventInput, health_event_with_metadata};

fn health_event() -> crate::event::Event {
    health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 1,
        rule_count: 1,
        threshold_config: crate::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    })
}

/// A directory in use that another user could read, on every platform: `0755` on Unix,
/// a `Users` read grant on Windows.
fn shared_directory(path: &std::path::Path) {
    std::fs::create_dir(path).expect("shared directory");
    std::fs::write(path.join("other"), b"").expect("a file of another use");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("shared mode");
    }
    #[cfg(windows)]
    {
        // A folder in the user profile inherits only the user, SYSTEM and
        // Administrators, which owner-only accepts; grant Users as a folder
        // elsewhere typically inherits.
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"])
            .output()
            .expect("run icacls");
        assert!(output.status.success(), "{output:?}");
    }
}

#[test]
fn durable_admission_with_a_shared_outbox_parent_rejects_before_jsonl_append() {
    let temp = tempdir().expect("temporary directory");
    let log_path = temp.path().join("events.jsonl");
    let parent = temp.path().join("shared");
    shared_directory(&parent);
    let outbox_path = parent.join("outbox.sqlite");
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
    sinks.add_best_effort("synthetic", Box::new(NoopSink));
    sinks.enable_persistent_replay_with_capacity(
        outbox_path.clone(),
        vec!["synthetic".to_string()],
        CapacityLimits::default(),
    );

    let error = sinks
        .persist_for_durable_replay_with_failures(&[health_event()])
        .expect_err("a shared outbox parent must be rejected");
    // The admission lock refuses the parent before anything is written.
    assert!(error.to_string().contains("outbox parent"), "{error}");
    assert!(!log_path.exists());
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 1);
}

#[test]
fn durable_health_of_a_missing_outbox_is_unavailable_without_creating_it() {
    let temp = tempdir().expect("temporary directory");
    let outbox_path = temp.path().join("private").join("outbox.sqlite");

    let health = durable_health_json_from_path(&outbox_path, &[]);
    assert_eq!(health["mode"], "unavailable");
    assert_eq!(health["error"]["class"], "durable_storage");
    assert!(!outbox_path.parent().expect("outbox parent").exists());
}

struct NoopSink;

impl EventSink for NoopSink {
    fn name(&self) -> &str {
        "synthetic"
    }

    fn emit(&self, _events: &[crate::event::Event]) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }
}
