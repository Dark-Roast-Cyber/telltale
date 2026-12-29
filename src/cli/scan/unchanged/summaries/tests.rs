use super::*;
use telltale_schema::clients::{ClientId, SourceKind};

fn source(name: &str) -> Source {
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: name.into(),
    }
}

/// A hash as the state has them.
fn hash(session: usize) -> String {
    format!("{session:032x}")
}

/// The state after a scan in which each source gave something to these sessions.
fn state_of(sources: &[(&str, &[usize])]) -> ScanState {
    let mut state = ScanState::default();
    let found = sources.iter().map(|(name, _)| source(name));
    state.replace_source_observations(&found.collect::<Vec<_>>(), 5);
    for (name, sessions) in sources {
        let sessions = sessions.iter().map(|session| hash(*session));
        state.note_sessions(&source(name), &sessions.collect());
    }
    state
}

/// Which of `left_out` join when the others of `there` are read, of which each gives
/// what `read` says.
fn joined<'a>(
    state: &ScanState,
    there: &[&'a str],
    left_out: &[&'a str],
    read: &dyn Fn(&str) -> &'static [usize],
) -> Vec<&'a str> {
    let mut closure = Closure::default();
    let id = "claude.projects";
    let read_one = |closure: &mut Closure, name: &str| {
        let sessions = read(name).iter().map(|session| hash(*session));
        closure.touch(id, EarlierSessions::Known(sessions.collect()));
        closure.touch(id, state.earlier_sessions(&source(name)));
    };
    let sources = there.iter().map(|name| source(name)).collect::<Vec<_>>();
    for (source_id, earlier) in state.sessions_of_gone(&sources) {
        closure.touch(&source_id, earlier);
    }
    for name in there.iter().filter(|name| !left_out.contains(name)) {
        read_one(&mut closure, name);
    }
    for (place, name) in left_out.iter().enumerate() {
        closure.leave_out(place, id, state.earlier_sessions(&source(name)));
    }
    let mut joined = BTreeSet::new();
    while let Some(place) = closure.next() {
        if joined.insert(place) {
            read_one(&mut closure, left_out[place]);
        }
    }
    joined.into_iter().map(|place| left_out[place]).collect()
}

#[test]
fn a_source_joins_those_it_shared_or_shares_a_session_with() {
    let state = state_of(&[
        ("a", &[1]),
        ("b", &[1, 2]),
        ("c", &[2, 3]),
        ("d", &[4]),
        ("e", &[]),
    ]);
    let all = ["a", "b", "c", "d", "e"];
    // What `a` gave has `b` read, and that `c`.
    assert_eq!(
        joined(&state, &all, &["b", "c", "d", "e"], &|_| &[]),
        ["b", "c"]
    );
    // `d` goes on with a session of `a`.
    let goes_on = |name: &str| -> &'static [usize] { if name == "d" { &[1] } else { &[] } };
    assert_eq!(
        joined(&state, &all, &["a", "b", "c", "e"], &goes_on),
        ["a", "b", "c"]
    );
    // `e` gives nothing and gave nothing.
    assert!(joined(&state, &all, &["a", "b", "c", "d"], &|_| &[]).is_empty());
    // `d` is gone, and then `a`.
    let there = ["a", "b", "c", "e"];
    assert!(joined(&state, &there, &there, &|_| &[]).is_empty());
    let there = ["b", "c", "d", "e"];
    assert_eq!(joined(&state, &there, &there, &|_| &[]), ["b", "c"]);
    // One that is new shares only what it gives.
    let there = ["a", "b", "c", "d", "e", "new"];
    assert!(joined(&state, &there, &all, &|_| &[]).is_empty());
}

/// Sessions with one hash are read together, which only costs the time.
#[test]
fn a_collision_has_more_read_and_none_left_out() {
    let state = state_of(&[("a", &[7]), ("of another session", &[7])]);
    let all = ["a", "of another session"];
    assert_eq!(joined(&state, &all, &all[1..], &|_| &[]), all[1..]);
}

#[test]
fn a_source_whose_sessions_are_not_known_is_one_of_every_session() {
    let mut state = state_of(&[("a", &[1]), ("b", &[2]), ("none", &[]), ("unknown", &[])]);
    state.forget_sessions(&source("unknown"));
    let all = ["a", "b", "none", "unknown"];
    // Left out, changed and gone.
    assert_eq!(
        joined(&state, &all, &["b", "none", "unknown"], &|_| &[]),
        ["b", "unknown"]
    );
    assert_eq!(joined(&state, &all, &all[..3], &|_| &[]), ["a", "b"]);
    assert_eq!(joined(&state, &all[..3], &all[..3], &|_| &[]), ["a", "b"]);
    // Where nothing was given, nothing is summed up otherwise.
    assert!(joined(&state, &all, &["a", "b", "unknown"], &|_| &[]).is_empty());
}

/// However long a chain is and however many are unknown, each source is found once for
/// each of its sessions, and once more if any session can be touched.
#[test]
fn a_source_is_found_a_few_times_at_most() {
    let id = "claude.projects";
    let of = |sessions: &[usize]| {
        EarlierSessions::Known(sessions.iter().map(|session| hash(*session)).collect())
    };
    for unknown in [0, 1, 500] {
        let mut closure = Closure::default();
        for at in 0..1_000 {
            closure.leave_out(at, id, of(&[at, at + 1]));
        }
        for at in 0..unknown {
            closure.leave_out(1_000 + at, id, EarlierSessions::Unknown);
        }
        closure.touch(id, of(&[0]));
        let (mut found, mut visits) = (BTreeSet::new(), 0);
        while let Some(place) = closure.next() {
            visits += 1;
            if found.insert(place) {
                let earlier = if place < 1_000 {
                    of(&[place, place + 1])
                } else {
                    EarlierSessions::Unknown
                };
                closure.touch(id, earlier);
            }
        }
        assert_eq!(found.len(), 1_000 + unknown);
        assert!(visits <= 3 * 1_000 + 2 * unknown, "{visits}");
    }
}

/// A read can find that a session of which it has nothing else completed a chain.
#[test]
fn a_source_is_of_the_sessions_that_it_looked_back_at() {
    let mut event = telltale_schema::event::scanner_error_event(&source("a"), &"synthetic");
    event.event_type = "detection".to_owned();
    event.session_id = "s".to_owned();
    let mut result = CanonicalProcessingResult::unsupported("synthetic");
    result
        .looked_back
        .push(telltale_core::canonical_runtime::LookedBack {
            event,
            matches: Default::default(),
            links: Vec::new(),
            replaces: None,
        });
    let mut shared = Shared {
        salt: String::new(),
        closure: Closure::default(),
        given: BTreeMap::new(),
    };
    shared.add((0, &source("a")), &result, false);
    assert_eq!(shared.given[&0].sessions.len(), 1);
}
