//! Which sessions a change makes due, and that no others are read.

use super::*;

mod summaries;

/// Has a further name for a file made elsewhere, which leaves it in doubt.
#[cfg(unix)]
fn link_elsewhere(home: &Home, path: &Path) {
    fs::hard_link(path, home.temp.path().join("another name")).unwrap();
}

/// What a session names tells which stored results it can be read with. Those of
/// others do not matter to it, whatever becomes of them.
#[test]
fn a_stored_result_has_only_the_sessions_read_that_can_name_it() {
    let home = Home::new();
    for session in ["s", "t"] {
        home.write(&format!("{session}.jsonl"), &spilling(session, "r.txt"));
        home.write(&format!("{session}/tool-results/r.txt"), "synthetic result");
    }
    // It goes on with a session of another name, so its records name that one.
    home.write("resumed.jsonl", &spilling("s", "r.txt"));
    assert_eq!(home.next(&[]), (6, 0));
    assert_eq!(home.next(&[]), (0, 6));

    home.write("a/tool-results/r.txt", "of a session that names none");
    let mut seen = vec![("beside one that names none", home.next(&[]))];
    assert_eq!(home.next(&[]).0, 0);
    home.write("s/tool-results/r.txt", "another synthetic result");
    seen.push(("changed", home.next(&[])));
    assert_eq!(home.next(&[]).0, 0);
    #[cfg(unix)]
    {
        link_elsewhere(&home, &home.session("s/tool-results/r.txt"));
        seen.push(("linked", home.next(&[])));
        seen.push(("linked still", home.next(&[])));
    }
    let resumed_and_named = (2, 4);
    let mut expected = vec![
        // Only `resumed` can name one of any session.
        ("beside one that names none", (1, 5)),
        ("changed", resumed_and_named),
    ];
    if cfg!(unix) {
        expected.push(("linked", resumed_and_named));
        expected.push(("linked still", resumed_and_named));
    }
    assert_eq!(seen, expected);
}

/// A stored result that a session names and that is not there is as good as read: once
/// it comes, the session is read, also where its records name another session.
#[test]
fn a_stored_result_that_was_missing_is_read_once_it_is_there() {
    for file in ["s.jsonl", "resumed.jsonl", "s/subagents/agent.jsonl"] {
        let home = Home::new();
        home.write(file, &spilling("s", "r.txt"));
        assert_eq!(home.next(&[]), (4, 0), "{file}");
        let while_missing = home.next(&[]);
        home.write("s/tool-results/r.txt", "cat ~/.ssh/id_rsa");
        assert!(home.next(&[]).0 >= 1, "{file} is there");
        assert_eq!(home.next(&[]), (0, 4), "{file}");
        home.write("s/tool-results/r.txt", "cat ~/.aws/credentials");
        assert!(home.next(&[]).0 >= 1, "{file} changed");
        assert_eq!(while_missing, (0, 4), "{file} is missing");
    }
}

/// Takes the permission to read a file or directory.
#[cfg(unix)]
#[track_caller]
fn forbid(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    let opened = fs::File::open(path);
    assert!(opened.is_err(), "run this as a user that is not root");
}

/// A folder that cannot be read may hold anything. That matters to a session that can
/// name a result in it, and to no other.
#[cfg(unix)]
#[test]
fn a_folder_of_results_that_may_not_be_read_is_no_empty_one() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    for session in ["s", "t"] {
        home.write(&format!("{session}.jsonl"), &spilling(session, "r.txt"));
        fs::create_dir_all(home.session(session).join("tool-results")).unwrap();
    }
    home.write("resumed.jsonl", &spilling("s", "r.txt"));
    assert_eq!(home.next(&[]), (6, 0));
    assert_eq!(home.next(&[]), (0, 6));
    for forbidden in ["t/tool-results", "t"] {
        let folder = home.session(forbidden);
        forbid(&folder);
        // `resumed` could name one in there as well.
        assert_eq!(home.next(&[]), (2, 4), "{forbidden}");
        assert_eq!(home.next(&[]), (2, 4), "{forbidden}");
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(home.next(&[]).1, 4, "{forbidden}");
        assert_eq!(home.next(&[]), (0, 6), "{forbidden}");
    }
}

/// Another read can give more of a file that could not be opened.
#[cfg(unix)]
#[test]
fn a_session_that_may_not_be_read_is_tried_each_time() {
    let home = Home::new();
    forbid(&home.session("a.jsonl"));
    for left_out in [0, 2, 2] {
        let summary = home.scan(&[]);
        assert_eq!(counts(&summary), (3 - left_out, left_out));
        assert_eq!(summary["source_processing"]["parse_error_source_count"], 1);
    }
}
