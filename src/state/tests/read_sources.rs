//! What the state keeps of the sources that were read whole.

use super::*;

fn source(name: &str) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: name.into(),
    }
}

/// The state of a scan at a time that read a source whole.
fn scanned(at: u64) -> ScanState {
    let mut state = ScanState::default();
    state.replace_source_observations(&[source("a"), source("b")], at);
    state.note_read_source("a", "one");
    state.note_read_source("b", "two");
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
    assert!(state.has_read_source("a", "one") && state.has_read_source("b", "two"));
    state.note_read_source("a", "three");
    assert!(state.has_read_source("a", "three") && !state.has_read_source("a", "one"));
    state.retain_read_sources(|path| path == "a");
    assert!(state.has_read_source("a", "three") && !state.has_read_source("b", "two"));
    state.forget_read_source("a");
    state.seal_read_sources();
    assert!(state.seen_detection_fingerprints.is_empty());
}

/// Every release notes when it scanned, and only this one that it knew the entries.
#[test]
fn entries_count_only_after_a_scan_that_knew_them() {
    let mut state = scanned(5);
    state.observe_sources(&[source("a")], 6);
    assert!(!reloaded(&state).has_read_source("a", "one"));
    state.seal_read_sources();
    assert!(reloaded(&state).has_read_source("a", "one"));
    state.source_observations.clear();
    assert!(!reloaded(&state).has_read_source("a", "one"));
}

/// What was held back is news then, and only reading finds it.
#[test]
fn entries_go_when_an_outbox_gave_something_up() {
    let named = |name: &str| Ok::<_, ()>(Some(name.to_owned()));
    let mut state = scanned(5);
    // An outbox that is new, and one that is as it was.
    for _ in 0..2 {
        state.forget_what_was_given_up(named("0@0/9"));
        assert!(reloaded(&state).has_read_source("a", "one"));
    }
    for given_up in [named("1@5/9"), named("0@0/10"), Ok(None), Err(())] {
        let mut state = reloaded(&state);
        state.forget_what_was_given_up(given_up);
        assert!(!reloaded(&state).has_read_source("a", "one"));
    }
}
