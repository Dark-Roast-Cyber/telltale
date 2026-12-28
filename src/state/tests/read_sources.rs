//! What the state keeps of the sources that were read whole.

use super::*;
use sha2::{Digest, Sha256};

fn source(name: &str) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: name.into(),
    }
}

fn hash(name: &str) -> String {
    hex::encode(&Sha256::digest(name)[..16])
}

fn has(state: &ScanState, path: &str, mark: &str) -> bool {
    state.read_source(path) == Some(&hash(mark))
}

/// The state of a scan at a time that read a source whole.
fn scanned(at: u64) -> ScanState {
    let mut state = ScanState::default();
    state.replace_source_observations(&[source("a"), source("b")], at);
    state.note_read_source("a", &hash("one"));
    state.note_read_source("b", &hash("two"));
    state.seal_read_sources();
    state
}

fn reloaded(state: &ScanState) -> ScanState {
    let mut state = ScanState::validate_native_bytes(&state.canonical_bytes().unwrap()).unwrap();
    state.check_read_sources();
    state
}

#[test]
fn one_entry_is_kept_for_each_source_that_is_still_there() {
    let mut state = reloaded(&scanned(5));
    assert!(has(&state, "a", "one") && has(&state, "b", "two"));
    state.note_read_source("a", &hash("three"));
    assert!(has(&state, "a", "three") && !has(&state, "a", "one"));
    state.retain_read_sources(|path| path == "a");
    assert!(has(&state, "a", "three") && !has(&state, "b", "two"));
    state.forget_read_source("a");
    state.seal_read_sources();
    assert!(state.seen_detection_fingerprints.is_empty());
}

/// Another release, or a command, saves what it changed and keeps what it does not know.
#[test]
fn entries_count_only_in_the_state_that_was_saved_with_them() {
    type Change = fn(&mut ScanState);
    let changes: [Change; 5] = [
        |state| state.observe_sources(&[source("a")], 6),
        // A clock that was set back.
        |state| state.replace_source_observations(&[source("a"), source("b")], 4),
        // It scanned in the same millisecond, and found or gave up something.
        |state| _ = state.seen_detection_fingerprints.insert("new".into()),
        |state| _ = state.seen_detection_fingerprints.remove("old"),
        |state| state.source_observations.clear(),
    ];
    let state = || {
        let mut state = scanned(5);
        state.seen_detection_fingerprints.insert("old".into());
        state.seal_read_sources();
        state
    };
    assert!(has(&reloaded(&state()), "a", "one"));
    for change in changes {
        let mut state = state();
        change(&mut state);
        assert!(!has(&reloaded(&state), "a", "one"));
        state.seal_read_sources();
        assert!(has(&reloaded(&state), "a", "one"));
    }
}

/// An entry that is not as this release writes them counts as none, sealed or not.
#[test]
fn an_entry_that_is_doubled_or_malformed_is_none() {
    let one = hash("one");
    for others in [
        vec![format!("telltale:read_source_v2:a:{}", hash("two"))],
        vec![format!("telltale:read_source_v2:a:{one}:x")],
        vec!["telltale:read_source_v2:a:".to_owned()],
    ] {
        let mut state = scanned(5);
        state.seen_detection_fingerprints.extend(others.clone());
        state.seal_read_sources();
        let state = reloaded(&state);
        assert!(state.read_source("a").is_none(), "{others:?}");
        assert!(has(&state, "b", "two"));
    }
    for mark in ["", "short", &one.to_uppercase(), &format!("{one}00")] {
        let mut state = scanned(5);
        state.note_read_source("a", mark);
        assert!(state.read_source("a").is_none(), "{mark}");
    }
    // Two seals, of which one is right.
    let mut state = scanned(5);
    let other = format!("telltale:read_sources_seal_v2:{}", "0".repeat(64));
    state.seen_detection_fingerprints.insert(other);
    assert!(reloaded(&state).read_source("a").is_none());
    // Those of a build between two releases.
    let mut state = ScanState::default();
    state.replace_source_observations(&[source("a")], 5);
    state.seen_detection_fingerprints.extend([
        format!("telltale:read_source_v1:a:{one}"),
        "telltale:read_sources_as_of_v1@5".to_owned(),
    ]);
    let state = reloaded(&state);
    assert!(state.read_source("a").is_none());
    assert!(state.seen_detection_fingerprints.is_empty());
}

/// What was held back is news then, and only reading finds it.
#[test]
fn entries_go_when_an_outbox_gave_something_up() {
    let named = |name: &str| Ok::<_, ()>(Some(name.to_owned()));
    let mut state = scanned(5);
    // An outbox that is new, and one that is as it was.
    for _ in 0..2 {
        state.forget_what_was_given_up(named("0@0/9"));
        state.seal_read_sources();
        assert!(has(&reloaded(&state), "a", "one"));
    }
    for given_up in [named("1@5/9"), named("0@0/10"), Ok(None), Err(())] {
        let mut state = reloaded(&state);
        state.forget_what_was_given_up(given_up);
        assert!(!has(&reloaded(&state), "a", "one"));
    }
}
