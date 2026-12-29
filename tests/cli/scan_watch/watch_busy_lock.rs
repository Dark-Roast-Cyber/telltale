//! `telltale watch` beside another scan that holds the state or outbox lock.

use super::*;
use fs4::FileExt;
use std::path::PathBuf;

const LONG: Duration = Duration::from_secs(60);
const BUSY: &str = "another Telltale process is using";

/// Holds the lock another Telltale process would hold while it uses `target`.
pub(super) fn hold(target: &Path) -> fs::File {
    let mut path = target.as_os_str().to_owned();
    path.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).unwrap();
    let deadline = Instant::now() + LONG;
    while FileExt::try_lock(&file).is_err() {
        assert!(Instant::now() < deadline, "lock stays taken");
        thread::sleep(Duration::from_millis(1));
    }
    file
}

struct Store {
    temp: tempfile::TempDir,
}

impl Store {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let store = Self { temp };
        fs::create_dir_all(store.sessions()).unwrap();
        // A scan told that there is one, but none has read what it says now.
        fs::write(store.sessions().join("old.jsonl"), "").unwrap();
        let (home, work) = (store.temp.path().join("home"), store.temp.path());
        let mut scan = isolated_session_store_command(&home, work, "scan");
        assert_success(&scan.args(["--client", "codex"]).output().unwrap());
        store.write("old");
        store
    }

    fn sessions(&self) -> PathBuf {
        self.temp.path().join("home/.codex/sessions")
    }

    fn state(&self) -> PathBuf {
        self.temp.path().join("state.json")
    }

    fn write(&self, name: &str) {
        let session = UC001_POSITIVE.replace("uc001", name);
        fs::write(self.sessions().join(format!("{name}.jsonl")), session).unwrap();
    }

    fn command(&self, options: &[&str]) -> Command {
        let home = self.temp.path().join("home");
        let mut command = isolated_session_store_command(&home, self.temp.path(), "watch");
        command
            .args(["--client", "codex", "--debounce-ms", "100"])
            .args(["--min-scan-interval-ms", "0"])
            .args(options);
        command
    }

    fn detections(&self) -> usize {
        let log = self.temp.path().join("events.jsonl");
        if !log.exists() {
            return 0;
        }
        let events = log_events(&log);
        let detections = events.iter().filter(|e| e["event_type"] == "detection");
        detections.count()
    }
}

pub(super) fn busy_messages(watch: &WatchProcess) -> usize {
    let lines = watch.messages.lock().unwrap();
    lines.iter().filter(|line| line.contains(BUSY)).count()
}

#[track_caller]
fn wait_until(watch: &mut WatchProcess, mut done: impl FnMut(&WatchProcess) -> bool) {
    let deadline = Instant::now() + LONG;
    while !done(watch) {
        if watch.child.try_wait().unwrap().is_some() || Instant::now() > deadline {
            watch.fail("watch did not get there");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_change_during_another_scan_is_reported_after_it() {
    let store = Store::new();
    let mut watch = WatchProcess::spawn(store.command(&[]));
    let lock = hold(&store.state());
    store.write("first");
    wait_until(&mut watch, |watch| busy_messages(watch) == 1);
    // More comes while it waits, over several tries.
    store.write("second");
    thread::sleep(Duration::from_secs(5));
    store.write("third");
    thread::sleep(Duration::from_secs(1));
    assert!(watch.child.try_wait().unwrap().is_none());
    assert_eq!(busy_messages(&watch), 1);
    assert_eq!(store.detections(), 0);
    drop(lock);
    let scan = watch.next_summary(LONG);
    assert_eq!(scan["source_processing"]["selected_source_count"], 3);
    assert_eq!(store.detections(), 3);
    let more = watch.summaries.recv_timeout(Duration::from_secs(1));
    assert!(more.is_err(), "{more:?}");
}

#[test]
fn a_watch_started_during_another_scan_waits_for_it() {
    for initial in [true, false] {
        let store = Store::new();
        // A heartbeat makes watch read the state before anything else.
        let mut options = vec!["--health-heartbeat-interval-seconds", "3600"];
        options.extend(initial.then_some("--initial-scan"));
        // However long watch takes to start, it meets the lock. It is ready only
        // after its initial scan, so the lock is not kept until then.
        let mut lock = Some(hold(&store.state()));
        let mut watch = WatchProcess::spawn_telling(store.command(&options), move |line| {
            if line.contains(BUSY) {
                lock.take();
            }
        });
        assert_eq!(watch.ready.contains("initial scan complete"), initial);
        wait_until(&mut watch, |_| store.detections() == 1);
        assert_eq!(busy_messages(&watch), 1);
        store.write("later");
        wait_until(&mut watch, |_| store.detections() == 2);
    }
}

/// Watch delivers what the outbox still holds about once a second.
#[test]
fn a_busy_outbox_does_not_end_an_idle_watch() {
    let store = Store::new();
    let work = store.temp.path();
    let quoted = |path: &Path| serde_json::to_string(&path.to_string_lossy()).unwrap();
    let outbox = work.join("private/outbox.sqlite");
    let config = work.join("config");
    fs::create_dir_all(config.join("outputs.d")).unwrap();
    let outputs = format!(
        "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n    path: {}\n",
        quoted(&outbox),
        quoted(&work.join("events.jsonl")),
    );
    fs::write(config.join("outputs.d/outputs.yaml"), outputs).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
    command
        .args(["watch", "--install-inventory-disabled", "--allow-fixtures"])
        .args(["--client", "codex", "--debounce-ms", "100"])
        .args(["--min-scan-interval-ms", "0", "--root"])
        .arg(work.join("home"))
        .arg("--config-dir")
        .arg(&config)
        .arg("--state-path")
        .arg(store.state());
    let mut watch = WatchProcess::spawn(command);
    let lock = hold(&outbox);
    // Nothing waits yet, so that is not said.
    thread::sleep(Duration::from_secs(3));
    assert_eq!(busy_messages(&watch), 0);
    store.write("new");
    wait_until(&mut watch, |watch| busy_messages(watch) == 1);
    assert!(watch.child.try_wait().unwrap().is_none());
    drop(lock);
    wait_until(&mut watch, |_| store.detections() == 1);
    // The next time it is busy is said again.
    let lock = hold(&outbox);
    store.write("newer");
    wait_until(&mut watch, |watch| busy_messages(watch) == 2);
    drop(lock);
    wait_until(&mut watch, |_| store.detections() == 2);
}

fn seconds_waited(watch: &WatchProcess) -> Vec<u64> {
    let lines = watch.messages.lock().unwrap();
    let ends = lines
        .iter()
        .filter_map(|line| line.split_once("are free again after "));
    ends.map(|(_, time)| time.strip_suffix(" seconds").unwrap().parse().unwrap())
        .collect()
}

/// What is said about a scan is said once, however often the scan is tried. A
/// wait lasts as long as the lock is held, also when what waited is gone.
#[test]
fn a_wait_is_said_once_and_ends_with_the_lock() {
    let store = Store::new();
    let mut watch = WatchProcess::spawn(store.command(&[]));
    let gone = store.sessions().join("gone.jsonl");
    let lock = hold(&store.state());
    store.write("gone");
    wait_until(&mut watch, |watch| busy_messages(watch) == 1);
    fs::remove_file(&gone).unwrap();
    // Nothing is left to scan, but the end is told.
    thread::sleep(Duration::from_secs(4));
    assert!(seconds_waited(&watch).is_empty());
    drop(lock);
    wait_until(&mut watch, |watch| seconds_waited(watch).len() == 1);
    assert!(seconds_waited(&watch)[0] >= 4);
    assert_eq!(store.detections(), 0);

    let lock = hold(&store.state());
    store.write("gone");
    wait_until(&mut watch, |watch| busy_messages(watch) == 2);
    // Watch met the lock before this, however long that took.
    let started = Instant::now();
    fs::remove_file(&gone).unwrap();
    // Longer than until the next tries, which find nothing to read.
    thread::sleep(Duration::from_secs(8));
    store.write("new");

    // More changes than are kept.
    let many = store.sessions().join("many");
    fs::create_dir(&many).unwrap();
    thread::sleep(Duration::from_secs(1));
    #[cfg(target_os = "linux")]
    wait_for_watch_ready(&mut watch.child, &many);
    for number in 0..6_000 {
        fs::write(many.join(format!("{number}.txt")), "").unwrap();
    }
    let told = |watch: &WatchProcess| {
        let lines = watch.messages.lock().unwrap();
        let told = lines
            .iter()
            .filter(|l| l.contains("scanning every session"));
        told.count()
    };
    wait_until(&mut watch, |watch| told(watch) == 1);
    // At least one further try.
    thread::sleep(Duration::from_secs(12));
    assert_eq!((told(&watch), busy_messages(&watch)), (1, 2));
    let held = started.elapsed().as_secs();
    drop(lock);
    wait_until(&mut watch, |watch| seconds_waited(watch).len() == 2);
    assert_eq!(store.detections(), 2);
    // One wait, from the session that is gone to the scan of the new one.
    let waited = seconds_waited(&watch)[1];
    assert!(waited >= held, "{waited} {held}");
}

/// The locks of the event log and the outbox are looked at before the sessions
/// are read, and not only once there is something to write.
#[test]
fn a_busy_log_is_found_before_the_sessions_are_read() {
    let store = Store::new();
    let mut watch = WatchProcess::spawn(store.command(&[]));
    store.write("first");
    wait_until(&mut watch, |_| store.detections() == 1);
    let lock = hold(&store.temp.path().join("events.jsonl"));
    // Nothing would be written for this one, written anew with what it said.
    store.write("first");
    wait_until(&mut watch, |watch| busy_messages(watch) == 1);
    // The scans before this one are done, however many they were.
    while watch.summaries.recv_timeout(Duration::from_secs(2)).is_ok() {}
    drop(lock);
    // The next one is that of the change.
    watch.next_summary(LONG);
}

#[test]
fn another_failure_still_ends_watch() {
    let store = Store::new();
    let mut watch = WatchProcess::spawn(store.command(&[]));
    fs::write(store.state(), "not a state").unwrap();
    store.write("new");
    let deadline = Instant::now() + LONG;
    let status = loop {
        if let Some(status) = watch.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "watch goes on");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(1));
    assert_eq!(busy_messages(&watch), 0);
}
