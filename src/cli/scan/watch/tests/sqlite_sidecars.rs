use super::*;

fn configured(database: &Path) -> WatchPathFilter {
    WatchPathFilter {
        sqlite_override: Some(database.to_path_buf()),
        exclusive_parent: None,
    }
}

fn store(name: &str) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().canonicalize().unwrap().join(name);
    std::fs::write(&database, b"synthetic").unwrap();
    (temp, database)
}

#[test]
fn normalize_watch_event_path_handles_sqlite_sidecars() {
    let wal = Path::new("/data/opencode/opencode.db-wal");
    assert_eq!(
        normalize_watch_event_path(wal),
        Some(PathBuf::from("/data/opencode/opencode.db"))
    );

    assert_eq!(
        normalize_watch_event_path(Path::new("/data/opencode/opencode.db-shm")),
        None
    );
    assert_eq!(
        normalize_watch_event_path(Path::new("/data/opencode/opencode.db-journal")),
        None
    );

    let store = "/data/.openclaw/agents/main/agent/openclaw-agent.sqlite";
    assert_eq!(
        normalize_watch_event_path(Path::new(&format!("{store}-wal"))),
        Some(PathBuf::from(store))
    );
    for suffix in ["-shm", "-journal"] {
        assert_eq!(
            normalize_watch_event_path(Path::new(&format!("{store}{suffix}"))),
            None
        );
    }

    let jsonl = Path::new("/home/user/.codex/sessions/session-a.jsonl");
    assert_eq!(normalize_watch_event_path(jsonl), Some(jsonl.to_path_buf()));

    // Non-SQLite names that merely end in a sidecar-like suffix are kept.
    let lookalike = Path::new("/home/user/.codex/sessions/notes-wal");
    assert_eq!(
        normalize_watch_event_path(lookalike),
        Some(lookalike.to_path_buf())
    );
}

#[test]
fn pending_changes_dedupe_sqlite_db_and_wal_to_one_target() {
    let (_temp, database) = store("opencode.db");
    let db_source = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".to_string(),
        path: database.clone(),
    };
    let index = BTreeMap::from([(db_source.path.clone(), vec![db_source.clone()])]);

    let mut pending = PendingWatchChanges::default();
    let event = NotifyEvent {
        kind: EventKind::Modify(notify::event::ModifyKind::Any),
        paths: vec![
            database.clone(),
            sqlite_sidecar_path(&database, "-wal"),
            sqlite_sidecar_path(&database, "-shm"),
        ],
        attrs: Default::default(),
    };
    pending.absorb(&event);

    assert!(!pending.is_empty());
    match pending.scan_action(&index) {
        WatchScanAction::Targeted(targets) => assert_eq!(targets, vec![db_source]),
        _ => panic!("expected targeted scan"),
    }
}

#[test]
fn pending_changes_target_arbitrarily_named_sqlite_wal() {
    let (_temp, database) = store("custom-store.sqlite");
    let source = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".into(),
        path: database,
    };
    let index = BTreeMap::from([(source.path.clone(), vec![source.clone()])]);
    let mut pending = PendingWatchChanges::default();
    pending.absorb_with_filter(
        &change(sqlite_sidecar_path(&source.path, "-wal")),
        &configured(&source.path),
    );
    match pending.scan_action(&index) {
        WatchScanAction::Targeted(sources) => assert_eq!(sources, [source]),
        _ => panic!("configured SQLite WAL must target its exact main file"),
    }
}

#[test]
fn configured_sqlite_names_take_precedence_over_sidecar_suffixes() {
    for name in [
        "custom.sqlite",
        "actual.db-wal",
        "actual.db-shm",
        "actual.db-journal",
    ] {
        let database = Path::new("/watch-test").join(name);
        let filter = configured(&database);
        assert_eq!(filter.normalize(&database), Some(database.clone()));
        assert_eq!(
            filter.normalize(Path::new(&format!("{}-wal", database.display()))),
            Some(database.clone())
        );
        for suffix in ["-shm", "-journal"] {
            assert_eq!(
                filter.normalize(Path::new(&format!("{}{suffix}", database.display()))),
                None
            );
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let (errors, _receive_errors) = mpsc::sync_channel(1);
        let overflow = AtomicBool::new(false);
        for _ in 0..WATCH_NOTIFICATION_CAPACITY * 2 {
            admit_filtered_watch_event(
                &tx,
                &errors,
                &overflow,
                Ok(change(format!("{}-shm", database.display()).into())),
                &filter,
            );
        }
        assert!(rx.try_recv().is_err());
        assert!(!overflow.load(Ordering::SeqCst));
    }
    let unrelated = Path::new("/watch-test/unrelated-wal");
    assert_eq!(
        configured(Path::new("/watch-test/custom.sqlite")).normalize(unrelated),
        Some(unrelated.to_path_buf())
    );
}

#[test]
fn configured_reader_sidecar_removals_do_not_reconcile() {
    for suffix in ["-shm", "-journal"] {
        let database = Path::new("/watch-test/custom.sqlite");
        let event = NotifyEvent::new(EventKind::Remove(notify::event::RemoveKind::Any))
            .add_path(format!("{}{suffix}", database.display()).into());
        let mut pending = PendingWatchChanges::default();
        pending.absorb_with_filter(&event, &configured(database));
        assert!(matches!(
            pending.scan_action(&BTreeMap::new()),
            WatchScanAction::Skip
        ));
    }
}

#[test]
fn exclusive_parent_admits_only_the_configured_store_and_its_wal() {
    let database = PathBuf::from("/watch-test/exclusive/custom.sqlite");
    let wal = PathBuf::from("/watch-test/exclusive/custom.sqlite-wal");
    let sibling = PathBuf::from("/watch-test/exclusive/other.db-wal");
    let elsewhere = PathBuf::from("/watch-test/other/session.jsonl");
    let filter = WatchPathFilter {
        sqlite_override: Some(database.clone()),
        exclusive_parent: Some("/watch-test/exclusive".into()),
    };
    assert_eq!(filter.normalize(&database), Some(database.clone()));
    assert_eq!(filter.normalize(&wal), Some(database.clone()));
    assert_eq!(filter.normalize(&sibling), None);
    assert_eq!(filter.normalize(&elsewhere), Some(elsewhere.clone()));
    let remove =
        |path| NotifyEvent::new(EventKind::Remove(notify::event::RemoveKind::Any)).add_path(path);
    let mut pending = PendingWatchChanges::default();
    pending.absorb_with_filter(&remove(sibling), &filter);
    assert!(pending.is_empty());
    pending.absorb_with_filter(&remove(wal), &filter);
    assert!(matches!(
        pending.scan_action(&BTreeMap::new()),
        WatchScanAction::Find
    ));
}

#[cfg(windows)]
#[test]
fn configured_windows_notifications_preserve_native_case_aliases() {
    let database = Path::new(r"C:\synthetic\Store-Σ.sqlite");
    assert_eq!(
        configured(database).normalize(Path::new(r"C:\synthetic\store-σ.sqlite-wal")),
        Some(database.to_path_buf())
    );
    assert_eq!(
        configured(database).normalize(Path::new(r"C:\synthetic\STORE-Σ.SQLITE-shm")),
        None
    );
}

#[cfg(unix)]
#[test]
fn configured_non_utf8_and_symlink_sidecars_use_their_names_not_targets() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let database = PathBuf::from(OsString::from_vec(
        b"/watch-test/custom\xff.sqlite".to_vec(),
    ));
    let mut sidecar = database.as_os_str().to_os_string();
    sidecar.push("-shm");
    assert_eq!(configured(&database).normalize(Path::new(&sidecar)), None);
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("custom.sqlite");
    std::fs::write(&database, b"synthetic metadata only").unwrap();
    let sidecar = temp.path().join("custom.sqlite-shm");
    std::os::unix::fs::symlink(&database, &sidecar).unwrap();
    assert_eq!(configured(&database).normalize(&sidecar), None);
}

#[test]
fn pending_changes_ignore_access_events_and_sidecar_only_writes() {
    let mut pending = PendingWatchChanges::default();
    pending.absorb(&NotifyEvent {
        kind: EventKind::Access(notify::event::AccessKind::Any),
        paths: vec![PathBuf::from("/watch-test/codex/sessions/session-a.jsonl")],
        attrs: Default::default(),
    });
    pending.absorb(&NotifyEvent {
        kind: EventKind::Modify(notify::event::ModifyKind::Any),
        paths: vec![PathBuf::from("/watch-test/opencode/opencode.db-shm")],
        attrs: Default::default(),
    });
    assert!(pending.is_empty());
}

/// The file beside a store can be anything. Waiting for a writer of a FIFO would keep
/// watch from starting and from ending, and nothing is told by what a link leads to.
#[cfg(unix)]
#[test]
fn an_unsuitable_shm_is_unknown_and_never_waited_for() {
    use std::os::unix::ffi::OsStrExt;
    let (temp, database) = store("opencode.db");
    let shm = sqlite_sidecar_path(&database, "-shm");
    let index = BTreeMap::from([(
        database.clone(),
        vec![Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "opencode.sqlite".to_string(),
            path: database.clone(),
        }],
    )]);
    // Whether the store has a sample, and whether it is known as it is.
    let seen = || {
        let (send, receive) = std::sync::mpsc::channel();
        let (database, index) = (database.clone(), index.clone());
        std::thread::spawn(move || {
            let sample = sqlite_commit_sample(&database).is_some();
            let known = known_sources::stamps(&index)[&database].is_some();
            send.send((sample, known)).unwrap();
        });
        let seen = receive.recv_timeout(Duration::from_secs(20));
        seen.expect("waited for the file beside the store")
    };
    assert_eq!(seen(), (false, true));
    std::fs::write(&shm, [1; 4 * SQLITE_COMMIT_SAMPLE_LEN]).unwrap();
    assert_eq!(seen(), (true, true));
    let elsewhere = temp.path().join("elsewhere");
    std::fs::rename(&shm, &elsewhere).unwrap();
    for target in [elsewhere, temp.path().join("nothing")] {
        std::os::unix::fs::symlink(target, &shm).unwrap();
        assert_eq!(seen(), (false, false));
        std::fs::remove_file(&shm).unwrap();
    }
    let name = std::ffi::CString::new(shm.as_os_str().as_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path; mkfifo only creates the entry.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(seen(), (false, false));
}
