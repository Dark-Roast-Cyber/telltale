//! A saved result is looked for while its session is read. What was there then must be
//! what the scan saw before, or the session is read again.

use super::*;

/// A session that was called after `session` and has a saved result.
fn saving(session: &str) -> String {
    let notice = format!(
        "<persisted-output>\nOutput too large (90KB). Full output saved to: /x/{session}/tool-results/r.txt\n\nPreview (first 2KB):\nx\n</persisted-output>"
    );
    let result = serde_json::json!({"type": "tool_result", "tool_use_id": "c1", "content": notice});
    let record = serde_json::json!({
        "type": "user", "sessionId": session, "uuid": "u-result",
        "timestamp": "2026-12-01T10:00:01Z",
        "message": {"role": "user", "content": [result]},
    });
    format!("{}{record}\n", attack(session))
}

/// What a rule finds in a saved result.
const FOUND: &str = "-----BEGIN RSA PRIVATE KEY-----";

/// Scans a project whose one session names a saved result, three times. What `before`
/// and `after` do comes right before and after the first read. Gives what each scan
/// read, and in which something was found in the result.
fn scans(prepare: impl FnOnce(&Path), steps: [fn(&Path); 2]) -> ([(usize, usize); 3], [bool; 3]) {
    scans_of("s.jsonl", prepare, steps)
}

/// The same with a transcript of any name, whose records are of session `s`.
fn scans_of(
    transcript: &str,
    prepare: impl FnOnce(&Path),
    [before, after]: [fn(&Path); 2],
) -> ([(usize, usize); 3], [bool; 3]) {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let path = session(directory, transcript, false, &saving("s"));
    let project = path.parent().unwrap().to_owned();
    prepare(&project);
    settle();
    let (sinks, rules) = (log_to(directory, None), RuleInputs::default());
    let mut findings = 0;
    let mut run = || {
        let counts = with_config(directory, &sinks, &rules, None, |config| {
            counts(&scan(config))
        });
        settle();
        let log = std::fs::read_to_string(directory.join("events.jsonl")).unwrap();
        let now = log.matches("secret.private_key").count();
        (counts, std::mem::replace(&mut findings, now) < now)
    };
    let step = |step: fn(&Path)| -> Box<dyn FnOnce()> {
        let project = project.clone();
        Box::new(move || step(&project))
    };
    let first = around_reads([[step(before), step(after)]], &mut run);
    let all = [first, run(), run()];
    (all.map(|scan| scan.0), all.map(|scan| scan.1))
}

fn save(project: &Path) {
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    std::fs::write(results.join("r.txt"), FOUND).unwrap();
}

fn hide(project: &Path) {
    std::fs::rename(project.join("s"), project.join("aside")).unwrap();
}

fn restore(project: &Path) {
    std::fs::rename(project.join("aside"), project.join("s")).unwrap();
}

/// The folder is the one it was, before and after. Only while the session was read it
/// was not there.
#[test]
fn a_result_that_was_missing_for_the_read_only_is_read_by_the_next_scan() {
    assert_eq!(
        scans(save, [hide, restore]),
        ([(1, 0), (1, 0), (0, 1)], [false, true, false])
    );
}

/// The same with another folder in its place, which has a result that says nothing.
#[test]
fn a_result_from_a_folder_put_in_place_for_the_read_only_is_not_taken_for_read() {
    let both = |project: &Path| {
        save(project);
        std::fs::create_dir_all(project.join("other/tool-results")).unwrap();
        let same_length = "x".repeat(FOUND.len());
        std::fs::write(project.join("other/tool-results/r.txt"), same_length).unwrap();
    };
    let exchange = |project: &Path| swap(&project.join("s"), &project.join("other"));
    assert_eq!(
        scans(both, [exchange, exchange]),
        ([(1, 0), (1, 0), (0, 1)], [false, true, false])
    );
}

/// It comes after the scan looked and is read, or right after it was looked for.
#[test]
fn a_result_that_comes_meanwhile_is_read_by_the_next_scan() {
    let nothing: fn(&Path) = |_| {};
    assert_eq!(
        scans(|_| {}, [save, nothing]),
        ([(1, 0), (1, 0), (0, 1)], [true, false, false])
    );
    assert_eq!(
        scans(|_| {}, [nothing, save]),
        ([(1, 0), (1, 0), (0, 1)], [false, true, false])
    );
}

/// It is gone after it was seen, and for good.
#[test]
fn a_result_that_goes_meanwhile_has_its_session_read_once_more() {
    let nothing: fn(&Path) = |_| {};
    let expected = ([(1, 0), (1, 0), (0, 1)], [false; 3]);
    assert_eq!(scans(save, [hide, nothing]), expected);
}

/// What is there or missing all the time is no reason to read the session again.
#[test]
fn a_result_that_stays_as_it_is_has_nothing_read_again() {
    let nothing: fn(&Path) = |_| {};
    let once = [(1, 0), (0, 1), (0, 1)];
    assert_eq!(scans(|_| {}, [nothing; 2]), (once, [false; 3]));
    assert_eq!(scans(save, [nothing; 2]), (once, [true, false, false]));
}

/// Where the file system ignores case, a name also finds a file that is listed in another
/// spelling. Hidden for the read only, it is no missing one. Elsewhere it is another
/// file, and the session is read once more than it had to be.
#[test]
fn a_result_in_another_spelling_is_not_taken_for_missing() {
    let hide: fn(&Path) = |project| {
        let folder = ["S", "\u{17f}", "s"].map(|name| project.join(name));
        let folder = folder.iter().find(|folder| folder.exists()).unwrap();
        std::fs::write(
            project.join("folder"),
            folder.as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        std::fs::rename(folder, project.join("aside")).unwrap();
    };
    let restore: fn(&Path) = |project| {
        let folder = std::fs::read_to_string(project.join("folder")).unwrap();
        std::fs::rename(project.join("aside"), folder).unwrap();
    };
    for (transcript, folder, file) in [
        ("s.jsonl", "s", "R.txt"),
        ("s.jsonl", "s", "r.TXT"),
        ("resumed.jsonl", "S", "r.txt"),
        ("resumed.jsonl", "\u{17f}", "r.txt"),
    ] {
        let save = |project: &Path| {
            let results = project.join(folder).join("tool-results");
            std::fs::create_dir_all(&results).unwrap();
            std::fs::write(results.join(file), FOUND).unwrap();
        };
        let nothing: fn(&Path) = |_| {};
        let is_found = scans_of(transcript, save, [nothing; 2]).1[0];
        let (read, found) = scans_of(transcript, save, [hide, restore]);
        eprintln!("{folder}/{file} is found as s/r.txt: {is_found}");
        assert_eq!(read, [(1, 0); 3], "{folder}/{file}");
        assert_eq!(found, [false, is_found, false], "{folder}/{file}");
    }
}
