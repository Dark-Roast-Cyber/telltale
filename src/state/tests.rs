use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::baseline::{
    BASELINE_HOST_HASH_PREFIX, BaselineKey, BaselineObservationTotals, BaselineSummary, PathClass,
    baseline_host_identity,
};
use crate::event::{DetectionEventInput, Evidence, detection_event};
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::source::Source;

use super::{
    BASELINE_STATE_VERSION, STATE_SCHEMA_VERSION, ScanSourceFingerprints, ScanState, StateLock,
    baseline_snapshot_id, detection_fingerprint, source_fingerprint, state_field_names,
};

#[test]
fn legacy_scan_state_fixture_is_rejected_without_rewriting_or_echoing_hosts() {
    let bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/state/legacy-scan-state.json"
    ));
    let fixture: Value = serde_json::from_slice(bytes).expect("legacy state fixture");
    for field in [
        "seen_source_fingerprints",
        "seen_detection_fingerprints",
        "baseline_snapshots",
        "baseline_source_contributions",
        "source_observations",
        "sqlite_ingestion_cursors",
        "install_inventory",
    ] {
        assert!(fixture.get(field).is_some(), "missing state family {field}");
    }
    assert!(fixture.get("state_schema_version").is_none());

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("legacy-scan-state.json");
    std::fs::write(&path, bytes).expect("write state fixture");
    let error = ScanState::load(&path).expect_err("older fixture must fail");
    let message = error.to_string();
    assert!(message.contains("older format"));
    assert!(message.contains("v0.7.0"));
    assert!(message.contains("was not changed"));
    assert!(!message.contains("internal.example.test"));
    assert_eq!(std::fs::read(&path).expect("unchanged"), bytes);
}

fn assert_unqualified_marker_rejection(bytes: &[u8], echoed: &str) {
    let error = ScanState::validate_native_bytes(bytes).expect_err("marker rejection");
    let message = error.to_string();
    assert!(message.contains("older format"), "{message}");
    assert!(message.contains("was not changed"), "{message}");
    assert!(
        message.contains("or be invalid"),
        "missing qualification: {message}"
    );
    assert!(
        message.contains("eligibility has not been validated"),
        "missing qualification: {message}"
    );
    assert!(message.contains("not invalid data"), "{message}");
    assert!(!message.contains(echoed), "echoed input: {message}");
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("state.json");
    std::fs::write(&path, bytes).expect("write");
    let loaded = ScanState::load(&path).expect_err("load must reject");
    assert_eq!(loaded.to_string(), message);
    assert_eq!(std::fs::read(&path).expect("unchanged"), bytes);
}

fn native_state_value() -> Value {
    serde_json::from_slice(&ScanState::default().canonical_bytes().unwrap()).unwrap()
}

fn host_summary(host: &str) -> Value {
    serde_json::json!({
        "key": {"client": "codex", "agent": null, "model": null, "provider": null},
        "observations": {
            "records": 1,
            "user_messages": 0,
            "assistant_messages": 0,
            "tool_calls": 1,
            "tool_results": 0,
            "session_meta": 0,
            "other": 0
        },
        "tool_call_counts": {},
        "path_class_counts": {},
        "network_host_counts": {host: 1}
    })
}

mod baseline_snapshots;
mod counted_units;
mod deduplication;
mod held_back;
mod read_sources;
mod reported;
mod schema_validation;
mod sqlite_cursors;

/// A process that is killed while it saves leaves its temporary file.
#[test]
fn the_next_writer_removes_what_a_killed_one_left() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("state.json");
    let id = "0123456789ab4def8123456789abcdef";
    let new = || uuid::Uuid::new_v4().simple().to_string();
    let left = [id.to_owned(), new(), new()]
        .map(|id| temp.path().join(format!(".state.json.telltale-tmp-{id}")));
    let others = [
        format!(".other.json.telltale-tmp-{id}"),
        // Other digits too: APFS and NTFS do not tell names apart by case.
        ".state.json.telltale-tmp-FEDCBA98765B4EDC8BA9876543210FED".to_owned(),
        format!(".state.json.telltale-tmp-{id}0"),
        ".state.json.telltale-tmp-notes".to_owned(),
        // No random UUID has another version or variant.
        ".state.json.telltale-tmp-0123456789ab1def8123456789abcdef".to_owned(),
        ".state.json.telltale-tmp-0123456789ab4defc123456789abcdef".to_owned(),
    ];
    for path in left
        .iter()
        .cloned()
        .chain(others.each_ref().map(|name| temp.path().join(name)))
    {
        std::fs::write(path, "{").expect("file");
    }
    // Not a file, so not one of ours. It does not keep the others from going.
    let directory = format!(".state.json.telltale-tmp-{}", id.replace('0', "b"));
    std::fs::create_dir(temp.path().join(&directory)).expect("directory");

    let lock = StateLock::acquire(&path).expect("lock");
    lock.remove_abandoned_temp_files(&path);
    ScanState::default().save_unlocked(&path).expect("save");

    let names = std::fs::read_dir(temp.path()).expect("directory");
    let names = names.map(|entry| entry.expect("entry").file_name().into_string().unwrap());
    let kept = ["state.json", "state.json.lock"].map(str::to_owned);
    assert_eq!(
        names.collect::<BTreeSet<_>>(),
        others
            .into_iter()
            .chain(kept)
            .chain([directory])
            .collect::<BTreeSet<_>>()
    );
}

/// A file that someone has linked is not only ours any more.
#[cfg(unix)]
#[test]
fn linked_temp_files_are_left() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("state.json");
    let name = || {
        let id = uuid::Uuid::new_v4().simple();
        temp.path().join(format!(".state.json.telltale-tmp-{id}"))
    };
    let (hard, symbolic, plain) = (name(), name(), name());
    let kept = temp.path().join("kept");
    std::fs::write(&kept, "{").expect("file");
    std::fs::write(&plain, "{").expect("file");
    std::fs::hard_link(&kept, &hard).expect("hard link");
    std::os::unix::fs::symlink(&kept, &symbolic).expect("symbolic link");
    let lock = StateLock::acquire(&path).expect("lock");
    lock.remove_abandoned_temp_files(&path);
    assert!(hard.exists() && symbolic.is_symlink() && kept.exists());
    assert!(!plain.exists());
}

/// A scan that cannot remove them saves its state, or says why it could not.
#[cfg(unix)]
#[test]
fn a_temp_file_that_cannot_be_removed_hides_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("state.json");
    let lock = StateLock::acquire(&path).expect("lock");
    let left = temp
        .path()
        .join(".state.json.telltale-tmp-0123456789ab4def8123456789abcdef");
    std::fs::write(&left, "{").expect("file");
    let mode = |mode| {
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(mode)).expect("mode");
    };
    mode(0o500);
    lock.remove_abandoned_temp_files(&path);
    let kept = left.exists();
    let saved = ScanState::default().save_unlocked(&path);
    mode(0o700);
    // An account that may write anywhere has removed it.
    if kept {
        let error = saved.expect_err("the directory takes no file");
        let error = error.downcast_ref::<std::io::Error>().expect("I/O error");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

/// Windows does not delete a file that another process holds open without sharing that.
#[cfg(windows)]
#[test]
fn a_temp_file_that_is_held_open_does_not_keep_the_state_from_being_saved() {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("state.json");
    let left = temp
        .path()
        .join(".state.json.telltale-tmp-0123456789ab4def8123456789abcdef");
    std::fs::write(&left, "{").expect("file");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(&left)
        .expect("holder");
    let lock = StateLock::acquire(&path).expect("lock");
    lock.remove_abandoned_temp_files(&path);
    assert!(left.exists());
    ScanState::default().save_unlocked(&path).expect("save");
    drop(holder);
    lock.remove_abandoned_temp_files(&path);
    assert!(!left.exists());
}
