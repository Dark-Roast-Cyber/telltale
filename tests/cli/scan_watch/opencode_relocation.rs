//! Relocated OpenCode stores: discovery and WAL-driven watch scans.

use super::*;

pub(super) fn seed_relocated_opencode(path: &Path) -> rusqlite::Connection {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, agent TEXT, model TEXT);
         CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT,
             seq INTEGER, time_updated INTEGER, data TEXT);
         INSERT INTO session_v2 VALUES ('synthetic-relocation', 'build', NULL);",
        )
        .unwrap();
    append_relocated_opencode(&connection, 1);
    connection
}

pub(super) fn append_relocated_opencode(connection: &rusqlite::Connection, sequence: i64) {
    connection
        .execute(
            "INSERT INTO session_message VALUES (?1, 'synthetic-relocation', 'user', ?2, ?3, ?4)",
            rusqlite::params![
                format!("synthetic-{sequence}"),
                sequence,
                1791849600000_i64 + sequence,
                serde_json::json!({"time":{"created":1791849600000_i64 + sequence},
                "text":"List the synthetic workspace.","files":[],"agents":[],"skills":[]})
                .to_string()
            ],
        )
        .unwrap();
}

/// POSIX locks belong to the process, so opening and closing a file of a store
/// this process has open drops SQLite's locks on it. The watch process then
/// takes the store for unused and truncates `-shm`, and the writer's next commit
/// dies with SIGBUS. On Unix another process therefore sets the time.
fn set_modified_now(path: &Path) {
    #[cfg(unix)]
    assert!(Command::new("touch").arg(path).status().unwrap().success());
    #[cfg(not(unix))]
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .unwrap();
}

/// Wait for the summary that reads every committed row. A scan woken by a
/// commit's WAL write can read the snapshot from before SQLite publishes that
/// commit, so one earlier summary may report one row fewer; watch re-checks
/// and reads the commit. No summary may report more rows than are committed.
fn receive_committed_rows(receive: &std::sync::mpsc::Receiver<Value>, committed: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let summary = receive
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("watch must read every committed row");
        let count = summary["source_processing"]["parsed_record_count"]
            .as_u64()
            .unwrap();
        assert!((committed - 1..=committed).contains(&count), "{summary}");
        if count == committed {
            return summary;
        }
    }
}

/// Test-only SQLite VFS that can hold one writer at the end of the WAL sync of
/// a commit: its frames are written and flushed, but SQLite has not yet
/// published the commit to new readers. The hold comes after the flush because
/// Windows reports a file change only once the write reaches the disk.
mod wal_sync_gate {
    use rusqlite::ffi;
    use std::ffi::c_int;
    use std::sync::{Condvar, Mutex, Once, OnceLock};
    use std::time::Duration;

    pub(super) const NAME: &str = "telltale-test-wal-sync-gate";

    type OpenFn = unsafe extern "C" fn(
        *mut ffi::sqlite3_vfs,
        ffi::sqlite3_filename,
        *mut ffi::sqlite3_file,
        c_int,
        *mut c_int,
    ) -> c_int;
    type SyncFn = unsafe extern "C" fn(*mut ffi::sqlite3_file, c_int) -> c_int;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Open,
        Armed,
        Holding,
    }

    static STATE: Mutex<State> = Mutex::new(State::Open);
    static CHANGED: Condvar = Condvar::new();
    static BASE_OPEN: OnceLock<OpenFn> = OnceLock::new();
    static BASE_SYNC: OnceLock<SyncFn> = OnceLock::new();
    /// Addresses of the base WAL methods and of the leaked gated copy.
    static WAL_METHODS: OnceLock<(usize, usize)> = OnceLock::new();

    pub(super) fn register() {
        static REGISTERED: Once = Once::new();
        REGISTERED.call_once(|| {
            // SAFETY: the default VFS lives for the process; the copy is leaked
            // so SQLite may keep its registered pointer forever.
            unsafe {
                let base = ffi::sqlite3_vfs_find(std::ptr::null());
                assert!(!base.is_null());
                let mut vfs = *base;
                BASE_OPEN.set(vfs.xOpen.unwrap()).unwrap();
                vfs.pNext = std::ptr::null_mut();
                vfs.zName = c"telltale-test-wal-sync-gate".as_ptr();
                vfs.xOpen = Some(open);
                assert_eq!(
                    ffi::sqlite3_vfs_register(Box::leak(Box::new(vfs)), 0),
                    ffi::SQLITE_OK
                );
            }
        });
    }

    unsafe extern "C" fn open(
        vfs: *mut ffi::sqlite3_vfs,
        name: ffi::sqlite3_filename,
        file: *mut ffi::sqlite3_file,
        flags: c_int,
        out_flags: *mut c_int,
    ) -> c_int {
        // SAFETY: SQLite passes the arguments of its own xOpen call through.
        let result = unsafe { BASE_OPEN.get().unwrap()(vfs, name, file, flags, out_flags) };
        if result == ffi::SQLITE_OK && flags & ffi::SQLITE_OPEN_WAL != 0 {
            // SAFETY: a successfully opened file carries its base methods; the
            // gated copy differs only in xSync and is leaked for the process.
            unsafe {
                let base = (*file).pMethods;
                let (expected, gated) = *WAL_METHODS.get_or_init(|| {
                    let mut methods = *base;
                    BASE_SYNC.set(methods.xSync.unwrap()).unwrap();
                    methods.xSync = Some(sync);
                    (
                        base as usize,
                        Box::leak(Box::new(methods)) as *const _ as usize,
                    )
                });
                assert_eq!(base as usize, expected);
                (*file).pMethods = gated as *const ffi::sqlite3_io_methods;
            }
        }
        result
    }

    unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
        // SAFETY: SQLite passes its own WAL file handle and sync flags through.
        let result = unsafe { BASE_SYNC.get().unwrap()(file, flags) };
        let mut state = STATE.lock().unwrap();
        if *state == State::Armed {
            *state = State::Holding;
            CHANGED.notify_all();
            drop(
                CHANGED
                    .wait_while(state, |state| *state == State::Holding)
                    .unwrap(),
            );
        }
        result
    }

    /// Hold the next WAL sync of a connection opened through this VFS, once
    /// it has flushed.
    pub(super) fn arm() {
        *STATE.lock().unwrap() = State::Armed;
    }

    pub(super) fn wait_until_holding(timeout: Duration) -> bool {
        let state = STATE.lock().unwrap();
        let (state, _) = CHANGED
            .wait_timeout_while(state, timeout, |state| *state != State::Holding)
            .unwrap();
        *state == State::Holding
    }

    pub(super) fn release() {
        *STATE.lock().unwrap() = State::Open;
        CHANGED.notify_all();
    }
}

#[test]
fn opencode_relocation_discovery_is_exact_additive_and_root_isolated() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let data = home.join(".local/share/opencode");
    drop(seed_relocated_opencode(&data.join("opencode.db")));
    drop(seed_relocated_opencode(&data.join("opencode-stable.db")));
    drop(seed_relocated_opencode(
        &data.join("nested/opencode-other.db"),
    ));
    let outside = root.join("PRIVATE-RELOCATION/custom-name.sqlite");
    drop(seed_relocated_opencode(&outside));
    drop(seed_relocated_opencode(
        &outside.with_file_name("opencode-neighbor.db"),
    ));
    for name in [
        "opencode-.db",
        "opencode-stable.db-wal",
        "opencode-stable.db-shm",
        "opencode-stable.db.bak",
        "unrelated.db",
    ] {
        fs::write(data.join(name), b"PRIVATE-RELOCATION not SQLite").unwrap();
    }
    let scan = |value: Option<&std::ffi::OsStr>, explicit: Option<&Path>, expected: u64| {
        let mut command = relocated_opencode_command(&home, &work, "scan");
        if let Some(value) = value {
            command.env("OPENCODE_DB", value);
        }
        if let Some(explicit) = explicit {
            command.arg("--root").arg(explicit);
            if explicit.join(".telltale-fixtures").is_file() {
                command.arg("--allow-fixtures");
            }
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let summary: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            summary["source_counts"]["opencode.sqlite"], expected,
            "{summary}"
        );
        assert_eq!(
            summary["source_processing"]["selected_source_count"],
            expected
        );
        assert_eq!(
            summary["source_processing"]["parsed_record_count"],
            expected
        );
        assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
        let log = fs::read_to_string(work.join("events.jsonl")).unwrap();
        for text in [&stdout, &log] {
            assert!(!text.contains("PRIVATE-RELOCATION"));
        }
    };
    scan(Some(outside.as_os_str()), None, 3);
    let relative = Path::new("../../../../PRIVATE-RELOCATION/custom-name.sqlite");
    scan(Some(relative.as_os_str()), None, 3);
    scan(None, None, 2);
    scan(Some(std::ffi::OsStr::new("")), None, 2);
    scan(Some(std::ffi::OsStr::new(":memory:")), None, 2);
    // An explicit home finds the same two stores, regardless of the variable.
    scan(Some(outside.as_os_str()), Some(&home), 2);
    // Its own data-home location matches the default file only.
    let explicit = root.join("explicit");
    drop(seed_relocated_opencode(
        &explicit.join("opencode/opencode.db"),
    ));
    drop(seed_relocated_opencode(
        &explicit.join("opencode/opencode-stable.db"),
    ));
    scan(Some(outside.as_os_str()), Some(&explicit), 1);
    drop(seed_relocated_opencode(&home.join("opencode/opencode.db")));
    drop(seed_relocated_opencode(
        &home.join("opencode/opencode-preview.db"),
    ));
    // A marker hides neither store of the home, and without one it is a fixture.
    fs::write(home.join(".telltale-fixtures"), b"").unwrap();
    scan(Some(outside.as_os_str()), Some(&home), 3);
    fs::remove_dir_all(home.join(".local")).unwrap();
    scan(Some(outside.as_os_str()), Some(&home), 1);
}

#[test]
fn opencode_relocation_watch_reads_wal_without_shm_loops_or_recursive_parent_watch() {
    use std::io::BufRead;
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let store = root.join("PRIVATE-RELOCATION");
    let nested = store.join("unrelated/nested");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&nested).unwrap();
    let database = store.join("custom-store.sqlite");
    let writer = seed_relocated_opencode(&database);
    // This test measures commits to an already-open WAL. Initialize sidecars
    // before watch registration rather than mixing their creation notifications
    // into the two measured commits. Creation has its own eventual-read test.
    // Dirty and restore the page in one transaction: SQLite can elide seq = seq.
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             BEGIN IMMEDIATE;
             UPDATE session_message SET seq = seq + 1;
             UPDATE session_message SET seq = seq - 1;
             COMMIT;",
        )
        .unwrap();
    assert!(
        fs::metadata(store.join("custom-store.sqlite-wal"))
            .unwrap()
            .len()
            > 0
    );
    assert_eq!(
        writer
            .query_row(
                "SELECT COUNT(*), MIN(seq) FROM session_message",
                [],
                |row| { Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)) }
            )
            .unwrap(),
        (1, 1)
    );
    drop(seed_relocated_opencode(&store.join("opencode-neighbor.db")));
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command
        .arg("--emit-activity")
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .env("OPENCODE_DB", &database)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if let Ok(summary) = serde_json::from_str::<Value>(&line) {
                let _ = send.send(summary);
            }
        }
    });
    let (ready, stderr_lines) = watch_ready_line(&mut child);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ready
                .recv_timeout(Duration::from_secs(60))
                .expect("watch must report readiness");
            #[cfg(target_os = "linux")]
            wait_for_watch_ready(&mut child, &store);
            #[cfg(target_os = "linux")]
            assert!(
                !observed_inotify_directories(child.id())
                    .unwrap()
                    .contains(&inotify_directory_identity(&nested))
            );
            append_relocated_opencode(&writer, 2);
            let first = receive_committed_rows(&receive, 2);
            assert_eq!(
                first["source_processing"]["selected_source_count"], 1,
                "{first}"
            );
            assert_eq!(
                first["source_processing"]["parsed_record_count"], 2,
                "{first}"
            );
            assert_eq!(
                first["source_discovery"]["basis"],
                "watch_source_index_snapshot"
            );
            let read_only = rusqlite::Connection::open_with_flags(
                &database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            assert_eq!(
                read_only
                    .query_row("SELECT COUNT(*) FROM session_message", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                2
            );
            drop(read_only);
            // A commit published between the watcher's pre-scan sample and its
            // read is read once more by a re-check. Outlast every re-check
            // window (the last delay is 10 s after a scan) before the quiet phase.
            let mut extras = 0;
            while let Ok(extra) = receive.recv_timeout(Duration::from_secs(11)) {
                extras += 1;
                assert!(extras <= 2, "re-checks kept rescanning: {extra}");
                assert_eq!(
                    extra["source_processing"]["parsed_record_count"], 2,
                    "{extra}"
                );
            }
            let mut shm = database.as_os_str().to_os_string();
            shm.push("-shm");
            set_modified_now(Path::new(&shm));
            fs::write(nested.join("ignored"), b"synthetic nested change").unwrap();
            fs::write(store.join("unrelated.txt"), b"synthetic sibling change").unwrap();
            assert!(
                matches!(
                    receive.recv_timeout(Duration::from_millis(750)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ),
                "reader SHM or unrelated siblings/descendants triggered a scan"
            );
            assert!(child.try_wait().unwrap().is_none());
            append_relocated_opencode(&writer, 3);
            let second = receive_committed_rows(&receive, 3);
            assert_eq!(second["source_processing"]["parse_error_source_count"], 0);
            assert!(child.try_wait().unwrap().is_none());
            let log = fs::read_to_string(work.join("events.jsonl")).unwrap();
            assert!(!log.contains("PRIVATE-RELOCATION"));
            assert!(!log.is_empty());
            assert!(log.lines().map(|line| serde_json::from_str::<Value>(line).unwrap())
            .any(|event| event["client"] == "opencode" && event["event_type"] == "activity"));
            assert!(
                log.lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .all(|event| event_schema_validator().is_valid(&event))
            );
        }));
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let stderr = stderr_lines.join().unwrap().join("\n");
    if let Err(panic) = result {
        eprintln!("synthetic existing-WAL child status: {status:?}; stderr: {stderr}");
        std::panic::resume_unwind(panic);
    }
}

/// `--root "$HOME"`, the form the scheduled scans use, reads the store where
/// OpenCode writes it on every platform, channel databases included, and a
/// commit to either wakes watch.
#[test]
fn opencode_store_below_an_explicit_home_is_scanned_and_watched() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let store = home.join(".local/share/opencode");
    fs::create_dir_all(&work).unwrap();
    let default = open_store_with_rows(&store.join("opencode.db"), 1);
    let channel = open_store_with_rows(&store.join("opencode-stable.db"), 10);

    // An explicit root ignores every location variable.
    let elsewhere = root.join("elsewhere");
    drop(seed_relocated_opencode(
        &elsewhere.join("opencode/opencode.db"),
    ));
    let explicit = |subcommand: &str| {
        let mut command = relocated_opencode_command(&home, &work, subcommand);
        command.arg("--root").arg(&home);
        for name in ["XDG_DATA_HOME", "LOCALAPPDATA", "APPDATA"] {
            command.env(name, &elsewhere);
        }
        command
    };
    let output = explicit("scan").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["source_counts"]["opencode.sqlite"], 2, "{summary}");
    assert_eq!(summary["source_processing"]["parsed_record_count"], 11);

    // Each commit leaves a row count that no earlier state of either store, or
    // of both, has, so a late event for the other store cannot pass for it.
    watch_reads_commit(explicit("watch"), &[2, 12], || {
        append_relocated_opencode(&default, 2)
    });
    watch_reads_commit(explicit("watch"), &[15, 17], || {
        channel.execute_batch("BEGIN IMMEDIATE").unwrap();
        for sequence in 11..=15 {
            append_relocated_opencode(&channel, sequence);
        }
        channel.execute_batch("COMMIT").unwrap();
    });
}

/// A channel store is enough: the default one need not exist.
#[test]
fn opencode_channel_store_alone_below_an_explicit_home_is_watched() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    let channel = open_store_with_rows(&home.join(".local/share/opencode/opencode-stable.db"), 1);
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command.arg("--root").arg(&home);
    watch_reads_commit(command, &[2], || append_relocated_opencode(&channel, 2));
}

/// A store in WAL mode with an open writer and `rows` committed messages.
fn open_store_with_rows(path: &Path, rows: i64) -> rusqlite::Connection {
    let writer = seed_relocated_opencode(path);
    writer
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    for sequence in 2..=rows {
        append_relocated_opencode(&writer, sequence);
    }
    writer
}

/// Run `command`, a watch, and require that after `commit` some scan reads one
/// of the row counts that only hold once the commit is included.
fn watch_reads_commit(mut command: Command, committed: &[u64], commit: impl FnOnce()) {
    use std::io::BufRead;
    let mut child = command
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if let Ok(summary) = serde_json::from_str::<Value>(&line.unwrap()) {
                let _ = send.send(summary);
            }
        }
    });
    let (ready, stderr_lines) = watch_ready_line(&mut child);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ready
            .recv_timeout(Duration::from_secs(60))
            .expect("watch must report readiness");
        commit();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let summary = receive
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("watch must read the commit");
            let count = summary["source_processing"]["parsed_record_count"]
                .as_u64()
                .unwrap();
            if committed.contains(&count) {
                break;
            }
        }
    }));
    let _ = child.kill();
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let stderr = stderr_lines.join().unwrap().join("\n");
    if let Err(panic) = result {
        eprintln!("explicit-home watch status: {status:?}; stderr: {stderr}");
        std::panic::resume_unwind(panic);
    }
}

/// SQLite writes a commit's WAL frames, which notify the watcher, before it
/// publishes the commit to readers, which notifies nothing. A scan that reads
/// in between sees the previous snapshot; watch must still read the commit
/// without waiting for a later write, and must then settle.
#[test]
fn opencode_relocation_watch_reads_a_commit_published_after_its_scan() {
    use std::io::BufRead;
    wal_sync_gate::register();
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let store = root.join("PRIVATE-RELOCATION");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let database = store.join("held-commit.sqlite");
    drop(seed_relocated_opencode(&database));
    let writer = rusqlite::Connection::open_with_flags_and_vfs(
        &database,
        rusqlite::OpenFlags::default(),
        wal_sync_gate::NAME,
    )
    .unwrap();
    // Every commit syncs the WAL; the dirty-and-restore commit creates the
    // sidecars before the watch starts.
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;
             BEGIN IMMEDIATE;
             UPDATE session_message SET seq = seq + 1;
             UPDATE session_message SET seq = seq - 1;
             COMMIT;",
        )
        .unwrap();
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .env("OPENCODE_DB", &database)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if let Ok(summary) = serde_json::from_str::<Value>(&line.unwrap()) {
                let _ = send.send(summary);
            }
        }
    });
    let (ready, stderr_lines) = watch_ready_line(&mut child);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ready
            .recv_timeout(Duration::from_secs(60))
            .expect("watch must report readiness");
        #[cfg(target_os = "linux")]
        wait_for_watch_ready(&mut child, &store);
        wal_sync_gate::arm();
        let append = thread::spawn(move || {
            append_relocated_opencode(&writer, 2);
            writer
        });
        assert!(
            wal_sync_gate::wait_until_holding(Duration::from_secs(30)),
            "writer never reached its WAL sync"
        );
        let held = receive.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(
            held["source_processing"]["parsed_record_count"], 1,
            "{held}"
        );
        wal_sync_gate::release();
        // Keep the writer open: closing the last connection checkpoints and
        // removes the WAL, which is itself a change.
        let _writer = append.join().unwrap();
        receive_committed_rows(&receive, 2);
        assert!(
            matches!(
                receive.recv_timeout(Duration::from_secs(2)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "an unchanged store must not be scanned again"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "watch exited unexpectedly"
        );
    }));
    // Never leave the writer held, even when an assertion failed.
    wal_sync_gate::release();
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let stderr = stderr_lines.join().unwrap().join("\n");
    if let Err(panic) = result {
        eprintln!("synthetic held-commit child status: {status:?}; stderr: {stderr}");
        std::panic::resume_unwind(panic);
    }
}

/// Sidecar creation can generate several native notifications. Unlike the
/// existing-WAL isolation test, require eventual committed-row visibility, not
/// a one-to-one relationship between filesystem events and SQLite commits.
#[test]
fn opencode_relocation_watch_observes_new_wal_sidecars() {
    use std::io::BufRead;
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let store = root.join("PRIVATE-RELOCATION");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let database = store.join("new-wal.sqlite");
    let writer = seed_relocated_opencode(&database);
    writer
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    assert!(!store.join("new-wal.sqlite-wal").exists());
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command
        .arg("--emit-activity")
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .env("OPENCODE_DB", &database)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if let Ok(summary) = serde_json::from_str::<Value>(&line) {
                let _ = send.send(summary);
            }
        }
    });
    let (ready, stderr_lines) = watch_ready_line(&mut child);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ready
            .recv_timeout(Duration::from_secs(60))
            .expect("watch must report readiness");
        #[cfg(target_os = "linux")]
        wait_for_watch_ready(&mut child, &store);
        append_relocated_opencode(&writer, 2);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut observed_commit = false;
        for _ in 0..64 {
            let summary = receive
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("watch must observe committed rows after WAL creation");
            let processing = &summary["source_processing"];
            assert_eq!(processing["selected_source_count"], 1, "{summary}");
            assert_eq!(processing["parse_error_source_count"], 0, "{summary}");
            assert_eq!(processing["quarantined_unit_count"], 0, "{summary}");
            let count = processing["parsed_record_count"].as_u64().unwrap();
            assert!((1..=2).contains(&count), "{summary}");
            if count == 2 {
                observed_commit = true;
                break;
            }
        }
        assert!(
            observed_commit,
            "WAL notifications never exposed the committed row"
        );
        assert!(
            fs::metadata(store.join("new-wal.sqlite-wal"))
                .unwrap()
                .len()
                > 0
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "watch exited unexpectedly"
        );
        let log = fs::read_to_string(work.join("events.jsonl")).unwrap();
        assert!(!log.contains("PRIVATE-RELOCATION"));
        let events = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            events
                .iter()
                .any(|event| event["client"] == "opencode" && event["event_type"] == "activity")
        );
        assert!(
            events
                .iter()
                .all(|event| event_schema_validator().is_valid(event))
        );
    }));
    // This watcher is intentionally unbounded: stop it only after observing the
    // required commit, or when unwinding a failed assertion.
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let stderr = stderr_lines.join().unwrap().join("\n");
    if let Err(panic) = result {
        eprintln!("synthetic WAL creation child status: {status:?}; stderr: {stderr}");
        std::panic::resume_unwind(panic);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn opencode_relocation_watch_skips_linked_default_database() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let data = home.join("data/opencode");
    fs::create_dir_all(&work).unwrap();
    drop(seed_relocated_opencode(&data.join("opencode-preview.db")));
    let outside = root.join("PRIVATE-DEFAULT/foreign.sqlite");
    drop(seed_relocated_opencode(&outside));
    std::os::unix::fs::symlink(&outside, data.join("opencode.db")).unwrap();
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command
        .env("XDG_DATA_HOME", home.join("data"))
        .args([
            "--iterations",
            "1",
            "--emit-activity",
            "--debounce-ms",
            "100",
            "--min-scan-interval-ms",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = WatchChildGuard::new(command.spawn().unwrap());
    let mut stdout = child.child_mut().stdout.take().unwrap();
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    wait_for_watch_ready(child.child_mut(), &data);
    // A new store makes watch look for every store again.
    drop(seed_relocated_opencode(&work.join("next.db")));
    fs::rename(work.join("next.db"), data.join("opencode-next.db")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.child_mut().try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            fail_watch(child.child_mut(), "linked-default watcher did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.disarm().wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let bytes = reader.join().unwrap().unwrap();
    let summary: Value = serde_json::from_slice(&bytes).unwrap();
    // The first scan of an installation reads every store but the linked one.
    assert_eq!(
        summary["source_processing"]["selected_source_count"], 2,
        "{summary}"
    );
    assert_eq!(
        summary["source_processing"]["parsed_record_count"], 2,
        "{summary}"
    );
    assert_eq!(summary["source_discovery"]["checked_status"], "first_error");
    assert_eq!(
        summary["source_discovery"]["best_effort_fallback_used"],
        true
    );
    assert_eq!(summary["source_processing"]["parse_error_source_count"], 0);
    let log = fs::read_to_string(work.join("events.jsonl")).unwrap();
    assert!(!log.is_empty());
    assert!(!log.contains("PRIVATE-DEFAULT"));
}

#[cfg(unix)]
#[test]
fn opencode_relocation_channel_roots_do_not_follow_symlink_components() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let outside = root.join("PRIVATE-CHANNEL/opencode");
    fs::create_dir_all(home.join("data")).unwrap();
    fs::create_dir_all(&work).unwrap();
    drop(seed_relocated_opencode(
        &outside.join("opencode-foreign.db"),
    ));
    std::os::unix::fs::symlink(&outside, home.join("data/opencode")).unwrap();
    std::os::unix::fs::symlink(outside.parent().unwrap(), root.join("linked-parent")).unwrap();
    for xdg in [home.join("data"), root.join("linked-parent")] {
        let mut command = relocated_opencode_command(&home, &work, "scan");
        let output = command.env("XDG_DATA_HOME", xdg).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            summary["source_processing"]["selected_source_count"], 0,
            "{summary}"
        );
        assert_eq!(summary["source_discovery"]["checked_status"], "first_error");
        assert_eq!(
            summary["source_discovery"]["best_effort_fallback_used"],
            true
        );
        assert!(
            !String::from_utf8(output.stdout)
                .unwrap()
                .contains("PRIVATE-CHANNEL")
        );
    }
}

/// OpenCode completes a tool call by updating its `session_part` row alone.
/// Watch must wake for that commit and read the message again, although the
/// message row and its time are unchanged and far behind the saved cursor, and
/// must then have nothing more to read.
#[test]
fn opencode_watch_reads_a_part_update_that_leaves_its_message_untouched() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let (home, work) = (root.join("home"), root.join("work"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let database = root.join("store/custom-store.sqlite");
    let writer = seed_relocated_opencode(&database);
    writer
        .execute_batch(
            r#"PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT,
                 time_created INTEGER, time_updated INTEGER, data TEXT, PRIMARY KEY (message_id, ordinal));
             INSERT INTO session_message VALUES ('synthetic-step', 'synthetic-relocation', 'assistant', 0, 1791840000000,
                 '{"agent":"build","model":{"id":"m","providerID":"p"},"content":[],"time":{"created":1791840000000}}');
             INSERT INTO session_part VALUES ('synthetic-step', 'synthetic-relocation', 0, 'tool', 'call', 1791840000000, 1791840000000,
                 '{"type":"tool","id":"call","name":"bash","executed":false,"time":{"created":1791840000000},
                   "state":{"status":"running","input":{"command":"ls"},"metadata":{}}}');"#,
        )
        .unwrap();
    // The cursor is past the step before watch starts, so a read of that step
    // can only come from its changed part.
    let scan = || -> Value {
        let output = relocated_opencode_command(&home, &work, "scan")
            .env("OPENCODE_DB", &database)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let count = |summary: &Value, kind: &str| {
        summary["source_processing"]["record_kind_counts"][kind].as_u64()
    };
    let first = scan();
    assert_eq!(count(&first, "tool_call"), Some(1), "{first}");
    assert_eq!(count(&first, "tool_result"), Some(0));
    let second = scan();
    assert_eq!(count(&second, "tool_call"), Some(0), "{second}");
    let mut command = relocated_opencode_command(&home, &work, "watch");
    command
        .args(["--debounce-ms", "100", "--min-scan-interval-ms", "0"])
        .env("OPENCODE_DB", &database)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout).lines() {
            if let Ok(summary) = serde_json::from_str::<Value>(&line.unwrap()) {
                let _ = send.send(summary);
            }
        }
    });
    let (ready, stderr_lines) = watch_ready_line(&mut child);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ready
            .recv_timeout(Duration::from_secs(60))
            .expect("watch must report readiness");
        writer
            .execute_batch(
                r#"UPDATE session_part SET time_updated = 1791859600000, data = json_set(data, '$.state',
                   json('{"status":"completed","input":{"command":"ls"},"content":[{"type":"text","text":"ok"}]}'));"#,
            )
            .unwrap();
        // A scan woken before SQLite publishes the commit still reads the old
        // snapshot, in which the step is behind the cursor; the one after it
        // reads the result.
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let summary = receive.recv_timeout(left).expect("the result is read");
            if count(&summary, "tool_call") == Some(1) {
                assert_eq!(count(&summary, "tool_result"), Some(1), "{summary}");
                break;
            }
            assert_eq!(count(&summary, "tool_call"), Some(0), "{summary}");
        }
        // One commit can wake watch once more for its second file. Then an
        // unchanged store is not scanned again.
        let mut further = 0;
        while let Ok(summary) = receive.recv_timeout(Duration::from_secs(3)) {
            assert_eq!(summary["emitted_count"], 0, "{summary}");
            further += 1;
            assert!(further < 3, "watch goes on scanning an unchanged store");
        }
    }));
    let _ = child.kill();
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let stderr = stderr_lines.join().unwrap().join("\n");
    if let Err(panic) = result {
        eprintln!("child status: {status:?}; stderr: {stderr}");
        std::panic::resume_unwind(panic);
    }
}
