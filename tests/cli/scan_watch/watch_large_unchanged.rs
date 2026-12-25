//! A session file over 128 MiB beside those that `telltale watch` leaves out
//! because they are unchanged, and while another process holds the scanner state.

use super::*;
use large_sources::pad;
use watch_busy_lock::{busy_messages, hold};
use watch_changed_only::{HARMLESS, LONG, Watched, attack};

/// A watch over a home that also holds the large session `big`, in which nothing
/// is found. A scan has read it, this watch has not.
fn with_large(options: &[&str], prepare: impl FnOnce(&Path)) -> Watched {
    Watched::prepared(options, |work| {
        let path = work.join("home/.claude/projects/demo/big.jsonl");
        let mut large = fs::File::create(path).unwrap();
        pad(&mut large, 129);
        written_long_ago(&large);
        prepare(work);
    })
}

/// One written just before it is read is read again in any case.
fn written_long_ago(file: &fs::File) {
    let time = std::time::SystemTime::now() - Duration::from_secs(3_600);
    file.set_modified(time).unwrap();
}

fn append(watched: &Watched, text: &str) {
    let path = watched.projects().join("demo/big.jsonl");
    let mut large = fs::OpenOptions::new().append(true).open(path).unwrap();
    large.write_all(text.as_bytes()).unwrap();
    written_long_ago(&large);
}

/// Another command each time: the same one again is not reported again.
fn attack_from(host: &str) -> String {
    let attack = attack("big").replace("bad.example", &format!("{host}.example"));
    attack.replace("u-big", &format!("u-{host}"))
}

fn count(scan: &Value, key: &str) -> u64 {
    scan["source_processing"][key].as_u64().unwrap_or_default()
}

fn reads_large(scan: &Value) -> bool {
    count(scan, "parsed_record_count") >= 129
}

/// Waits until watch has said so often that another process is at work.
#[track_caller]
fn until_busy(watched: &mut Watched, times: usize) {
    let deadline = Instant::now() + LONG;
    while busy_messages(&watched.watch) < times {
        if Instant::now() > deadline {
            watched.watch.fail("watch did not find the lock taken");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The next scan that reads the large session, and those before it.
#[track_caller]
fn until_read(watched: &mut Watched) -> (Vec<Value>, Value) {
    until(watched, |_, scan| reads_large(scan))
}

/// The next scan that is `wanted`, and those before it. With heartbeats there is
/// always another one.
#[track_caller]
fn until(watched: &mut Watched, wanted: impl Fn(&Watched, &Value) -> bool) -> (Vec<Value>, Value) {
    let deadline = Instant::now() + LONG;
    let mut before = Vec::new();
    loop {
        let scan = watched.watch.next_summary(LONG);
        if wanted(watched, &scan) {
            return (before, scan);
        }
        assert!(Instant::now() < deadline, "no such scan: {scan}");
        before.push(scan);
    }
}

/// A large session is left out until it changes, as a small one is. While it waits
/// for its turn it makes no scan of its own, whatever else happens.
#[test]
fn a_new_session_does_not_read_an_unchanged_large_one() {
    let mut watched = with_large(&[], |_| {});
    watched.write("demo/new.jsonl", "new");
    let scans = watched.scans_until(&["new"]);
    assert_eq!(parsed(&scans), 1);
    // The large one, two small ones and a store.
    assert_eq!(count(&scans[0], "unchanged_source_count"), 4);

    append(&watched, &attack_from("one"));
    let (before, _) = until_read(&mut watched);
    assert_eq!(before, Vec::<Value>::new());
    assert_eq!(watched.reported(), ["big", "new"]);

    append(&watched, &attack_from("two"));
    let gone = watched.projects().join("demo/gone.txt");
    for _ in 0..4 {
        fs::write(&gone, "").unwrap();
        fs::remove_file(&gone).unwrap();
        thread::sleep(Duration::from_millis(400));
    }
    let (before, _) = until_read(&mut watched);
    assert_eq!(before, Vec::<Value>::new());
    assert_eq!(watched.reported(), ["big", "big", "new"]);

    watched.write("demo/newer.jsonl", "newer");
    let scans = watched.scans_until(&["big", "big", "new", "newer"]);
    assert_eq!(parsed(&scans), 1);
    assert_eq!(count(&scans[0], "unchanged_source_count"), 5);
    assert_eq!(count(&scans[0], "waiting_large_source_count"), 0);
}

/// Written last, a tool result changes what a large transcript says as well.
#[test]
fn a_tool_result_written_beside_a_large_session_reads_it_again() {
    let mut watched = with_large(&[], |_| {});
    append(&watched, HARMLESS);
    until_read(&mut watched);
    let results = watched.projects().join("demo/big/tool-results");
    fs::create_dir_all(&results).unwrap();
    fs::write(results.join("toolu_1.txt"), "synthetic").unwrap();
    until_read(&mut watched);
    // That was all: the next scan finds it unchanged. A path that is written in
    // another way than that of the session makes no difference.
    watched.write("other/new.jsonl", "new");
    let scans = watched.scans_until(&["new", "old-a", "old-b"]);
    let last = scans.last().unwrap();
    assert!(!scans.iter().any(reads_large));
    assert_eq!(count(last, "waiting_large_source_count"), 0);
    assert_eq!(count(last, "unchanged_source_count"), 4);
}

/// A large session that comes due while another process holds the state is read
/// once that is done, without another change. A stop signal ends watch meanwhile.
#[test]
fn a_large_session_that_comes_due_waits_for_another_process() {
    let mut watched = with_large(&[], |_| {});
    let state = watched.temp.path().join("state.json");
    append(&watched, &attack_from("one"));
    until_read(&mut watched);
    let lock = hold(&state);
    append(&watched, &attack_from("two"));
    until_busy(&mut watched, 1);
    thread::sleep(Duration::from_secs(4));
    assert_eq!(watched.reported(), ["big"]);
    assert_eq!(busy_messages(&watched.watch), 1);
    drop(lock);
    until_read(&mut watched);
    assert_eq!(watched.reported(), ["big", "big"]);

    #[cfg(unix)]
    {
        let _lock = hold(&state);
        append(&watched, &attack_from("three"));
        until_busy(&mut watched, 2);
        let watch = &mut watched.watch.child;
        // SAFETY: the child was not waited for, so its ID is its own.
        unsafe { libc::kill(watch.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + LONG;
        while watch.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "watch goes on");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(watch.wait().unwrap().success());
        assert_eq!(watched.reported(), ["big", "big"]);
    }
}

/// A heartbeat reads every session, but a large one only if it changed since, and
/// goes on while that waits.
#[test]
fn heartbeats_read_a_large_session_once() {
    let mut watched = with_large(&["--health-heartbeat-interval-seconds", "1"], |_| {});
    until_read(&mut watched);
    let health = |watched: &Watched| watched.health().len();
    let before = health(&watched);
    for _ in 0..3 {
        let scan = watched.watch.next_summary(LONG);
        assert!(!reads_large(&scan));
        // Two sessions and a store; the large one is counted beside them.
        assert_eq!(count(&scan, "selected_source_count"), 3);
        assert_eq!(count(&scan, "unchanged_source_count"), 1);
    }
    assert!(health(&watched) > before);
    let left_out = |watched: &mut Watched, as_what: &str| {
        let before = health(watched);
        for _ in 0..3 {
            let scan = watched.watch.next_summary(LONG);
            assert!(!reads_large(&scan));
            assert_eq!(count(&scan, "parse_error_source_count"), 0);
            assert_eq!(count(&scan, as_what), 1);
        }
        assert!(health(watched) > before);
    };
    // A line that is no record stays one, so it is no reason to read the file again.
    append(&watched, &format!("{HARMLESS}{{no json\n"));
    until_read(&mut watched);
    left_out(&mut watched, "unchanged_source_count");
    // One that cannot be read at all is tried again after at least a minute, however
    // fast it failed.
    let path = watched.projects().join("demo/big.jsonl");
    let bytes = fs::metadata(&path).unwrap().len();
    let large = fs::OpenOptions::new().write(true).open(&path).unwrap();
    large.set_len(0).unwrap();
    large.set_len(bytes).unwrap();
    append(&watched, "\n");
    until(&mut watched, |_, scan| {
        count(scan, "parse_error_source_count") == 1
    });
    left_out(&mut watched, "waiting_large_source_count");
    // What is written then is read sooner.
    append(&watched, &attack_from("one"));
    until(&mut watched, |watched, _| {
        watched.reported().contains(&"big".to_owned())
    });
}

/// Rules that change while a large session waits are applied to it when it is read,
/// which also tells that every other session is to be read with them.
#[test]
fn rules_that_change_while_a_large_session_waits_reach_every_session() {
    let rule = |text: &str| {
        format!(
            "title: synthetic\nid: 1523429f-99fb-4ca1-85ff-dfa1ea08477d\nname: synthetic.rule\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|re: '{text}'\n    condition: selection\nlevel: high\ntelltale:\n    category: synthetic\n    score: 60\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n"
        )
    };
    let said = |session: &str| {
        HARMLESS
            .replace("harmless", session)
            .replace("hello", "synthetic-needle")
    };
    let mut watched = with_large(&["--rules", "rule.yaml"], |work| {
        fs::write(work.join("rule.yaml"), rule("something-else")).unwrap();
        let quiet = work.join("home/.claude/projects/demo/quiet.jsonl");
        fs::write(quiet, said("quiet")).unwrap();
    });
    append(&watched, &said("big"));
    until_read(&mut watched);
    assert_eq!(watched.reported(), Vec::<String>::new());
    // Held, so that it waits until the rules are written.
    let lock = hold(&watched.temp.path().join("state.json"));
    append(&watched, HARMLESS);
    let rules = watched.temp.path().join("rule.yaml");
    fs::write(rules, rule("synthetic-needle")).unwrap();
    drop(lock);
    let scans = watched.scans_until(&["big", "old-a", "old-b", "quiet"]);
    assert_eq!(scans.iter().filter(|scan| reads_large(scan)).count(), 1);
    assert_eq!(watched.settle(), Vec::<Value>::new());
}

fn parsed(scans: &[Value]) -> u64 {
    let of = |scan: &Value| count(scan, "parsed_record_count");
    scans.iter().map(of).sum()
}
