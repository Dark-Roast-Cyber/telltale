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
    let mut touched = Touched::default();
    let add = |touched: &mut Touched, name: &str| {
        touched.add(state.earlier_sessions(&source(name)));
        let sessions = read(name).iter().map(|session| hash(*session));
        touched.sessions.extend(sessions);
    };
    let sources = there.iter().map(|name| source(name)).collect::<Vec<_>>();
    for (_, earlier) in state.sessions_of_gone(&sources) {
        touched.add(earlier);
    }
    for name in there.iter().filter(|name| !left_out.contains(name)) {
        add(&mut touched, name);
    }
    let mut joined = Vec::new();
    loop {
        let joins = |name: &&&str| {
            !joined.contains(*name) && touched.has_one_of(&state.earlier_sessions(&source(name)))
        };
        let Some(name) = left_out.iter().find(joins) else {
            return joined;
        };
        joined.push(*name);
        add(&mut touched, name);
    }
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
        ["unknown", "b"]
    );
    assert_eq!(joined(&state, &all, &all[..3], &|_| &[]), ["a", "b"]);
    assert_eq!(joined(&state, &all[..3], &all[..3], &|_| &[]), ["a", "b"]);
    // Where nothing was given, nothing is summed up otherwise.
    assert!(joined(&state, &all, &["a", "b", "unknown"], &|_| &[]).is_empty());
}
