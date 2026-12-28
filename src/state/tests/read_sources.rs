//! What the state keeps of the sources that were read whole.

use super::*;
use crate::state::EarlierSessions;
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

/// The sessions of a source are known only from an entry that holds all of them.
#[test]
fn sessions_are_known_up_to_a_number_and_from_a_whole_entry() {
    let sessions = |count: usize| (0..count).map(|at| hash(&at.to_string())).collect();
    let mut state = scanned(5);
    for (count, is_known) in [(0, true), (1, true), (64, true), (65, false)] {
        state.note_sessions(&source("a"), &sessions(count));
        state.seal_read_sources();
        let earlier = reloaded(&state).earlier_sessions(&source("a"));
        let expected = if is_known {
            EarlierSessions::Known(sessions(count))
        } else {
            EarlierSessions::Unknown
        };
        assert_eq!(earlier, expected, "{count}");
    }
    state.note_sessions(&source("a"), &sessions(2));
    let earlier = |state: &ScanState| state.earlier_sessions(&source("a"));
    let entry = |state: &ScanState| {
        let seen = &state.seen_detection_fingerprints;
        super::super::key_from(seen, "telltale:read_source_sessions_v2:").unwrap()
    };
    let entry = entry(&state);
    let one = &entry[..entry.len() - 33];
    for damaged in [
        one.to_owned(),
        entry[..entry.len() - 1].to_owned(),
        format!("{entry}{},", hash("more")),
        entry.replace(":02:", ":01:"),
        entry.replace(":02:", ":+2:"),
        entry.replace(":02:", ":"),
    ] {
        let mut state = reloaded(&scanned(5));
        state.seen_detection_fingerprints.insert(damaged.clone());
        assert_eq!(earlier(&state), EarlierSessions::Unknown, "{damaged}");
        // Beside a good one.
        state.seen_detection_fingerprints.insert(entry.clone());
        assert_eq!(earlier(&state), EarlierSessions::Unknown, "{damaged}");
    }
    // Only one that the last scan did not find gave nothing.
    let mut state = scanned(5);
    assert_eq!(earlier(&state), EarlierSessions::Unknown);
    assert_eq!(state.earlier_sessions(&source("c")), EarlierSessions::New);
    state.source_observations.clear();
    assert_eq!(
        state.earlier_sessions(&source("c")),
        EarlierSessions::Unknown
    );
}

#[test]
fn sessions_are_kept_for_the_sources_that_are_there() {
    let mut state = scanned(5);
    let sessions = |name: &str| BTreeSet::from([hash(name)]);
    for name in ["a", "b"] {
        state.note_sessions(&source(name), &sessions(name));
    }
    let gone = state.sessions_of_gone(&[source("a")]);
    let group = "claude.projects".to_owned();
    assert_eq!(gone, [(group, EarlierSessions::Known(sessions("b")))]);
    state.retain_sessions(&[source("a")]);
    let known = |state: &ScanState, name: &str| {
        state.earlier_sessions(&source(name)) == EarlierSessions::Known(sessions(name))
    };
    assert!(known(&state, "a") && !known(&state, "b"));
    state.retain_sessions(&[]);
    assert!(!known(&state, "a"));
    assert!(has(&state, "a", "one"), "what was read is another matter");
}

/// Two paths that are no text have one key, and so has a text with U+FFFD in it.
#[cfg(unix)]
#[test]
fn a_source_with_a_path_like_that_of_another_has_unknown_sessions() {
    use std::os::unix::ffi::OsStrExt;
    let of = |path: &[u8]| Source {
        path: std::ffi::OsStr::from_bytes(path).into(),
        ..source("a")
    };
    let alike = [of(b"n\xff"), of(b"n\xfe"), of("n\u{fffd}".as_bytes())];
    let mut state = scanned(5);
    for source in &alike {
        assert_eq!(state.earlier_sessions(source), EarlierSessions::Unknown);
    }
    state.observe_sources(&alike, 5);
    for source in &alike {
        state.note_sessions(source, &BTreeSet::from([hash("one")]));
    }
    for source in &alike {
        assert_eq!(state.earlier_sessions(source), EarlierSessions::Unknown);
    }
    let gone = state.sessions_of_gone(&[source("a"), source("b")]);
    let unknown = ("claude.projects".to_owned(), EarlierSessions::Unknown);
    assert_eq!(gone, [unknown]);
}
