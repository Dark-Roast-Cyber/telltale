use super::*;

fn lasting(path: &Path) -> Option<[u8; 32]> {
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "synthetic".to_string(),
        path: path.to_path_buf(),
    };
    let stamps = stamps(&index_of([source]));
    let stamp = stamps.into_values().next().unwrap()?;
    stamp.lasting(&mut AlongHashes::default())
}

fn set_modified(path: &Path, time: SystemTime) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

/// How long ago a file must have been written depends on what its times can tell.
#[test]
fn a_time_is_settled_once_a_later_write_has_another() {
    let now = SystemTime::now();
    let since = now.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let whole = |ago: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(since.as_secs() - ago);
    assert!(!unsettled(now).is_zero());
    assert!(unsettled(now - Duration::from_millis(500)).is_zero());
    // One that only tells the second.
    assert!(!unsettled(whole(0)).is_zero());
    assert!(unsettled(whole(3)).is_zero());
    // Another clock.
    assert!(!unsettled(now + Duration::from_millis(20)).is_zero());
    assert!(unsettled(now + Duration::from_secs(60)).is_zero());
}

/// A store was read as it was stamped only if just its files were opened. One more can
/// be another thread's, or the one that was read in place of the store.
#[cfg(unix)]
#[test]
fn a_store_is_read_as_stamped_from_exactly_its_files() {
    use std::os::fd::AsRawFd;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap().join("s.db");
    let of = |name: &str, bytes: usize| {
        let file = path.with_file_name(name);
        std::fs::write(&file, vec![1; bytes]).unwrap();
        let file = std::fs::File::open(file).unwrap();
        OpenFile::of(file.as_raw_fd()).unwrap().unwrap()
    };
    let stamp = || {
        let source = Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "synthetic".to_string(),
            path: path.clone(),
        };
        stamps(&index_of([source])).into_values().next().unwrap()
    };
    let is_of = |stamp: &Stamp, files: &[&OpenFile]| {
        let files = files.iter().map(|file| **file);
        let mut opened = Opened::default();
        opened.add(Read::Store(&path, &files.collect::<Vec<_>>()));
        stamp.is_of(&opened)
    };
    let (store, other, empty) = (of("s.db", 9), of("other", 9), of("empty", 0));
    let alone = stamp().unwrap();
    assert!(is_of(&alone, &[&store]));
    for files in [&[][..], &[&other], &[&store, &other], &[&store, &empty]] {
        assert!(!is_of(&alone, files), "{files:?}");
    }
    let (wal, shm) = (of("s.db-wal", 9), of("s.db-shm", 4096));
    let whole = stamp().unwrap();
    assert!(is_of(&whole, &[&shm, &store, &wal]));
    for files in [
        &[&store, &wal][..],
        &[&store, &shm],
        &[&wal, &shm],
        &[&store, &wal, &other],
        &[&store, &other, &shm],
        &[&store, &wal, &shm, &other],
    ] {
        assert!(!is_of(&whole, files), "{files:?}");
    }
    assert!(!is_of(&alone, &[&store, &wal, &shm]));

    // Another index that publishes the same.
    let lasting = || {
        std::thread::sleep(Duration::from_millis(60));
        stamp().unwrap().lasting(&mut AlongHashes::default())
    };
    let known = lasting();
    assert!(known.is_some());
    assert_eq!(lasting(), known);
    of("copy", 4096);
    std::fs::rename(path.with_file_name("copy"), path.with_file_name("s.db-shm")).unwrap();
    assert_ne!(lasting(), known);
}

/// A pipe among the stored results is not opened, which its writer would notice.
#[cfg(unix)]
#[test]
fn a_pipe_beside_a_session_is_not_opened() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().canonicalize().unwrap();
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    let session = project.join("s.jsonl");
    std::fs::write(&session, "synthetic").unwrap();
    let pipe = results.join("r.txt");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    std::thread::scope(|scope| {
        // Waits until someone opens the pipe to read it.
        let writer = scope.spawn(|| std::fs::File::options().write(true).open(&pipe).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        let stamp = lasting(&session);
        std::thread::sleep(Duration::from_millis(100));
        let was_opened = writer.is_finished();
        if !was_opened {
            std::fs::File::open(&pipe).unwrap();
        }
        assert!(!was_opened);
        assert_eq!(stamp, None);
    });
}

/// A file written so recently that another write could leave the same times has no
/// lasting stamp, nor does a session read along with one.
#[test]
fn a_file_that_is_not_settled_has_no_lasting_stamp() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().canonicalize().unwrap();
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    let (session, result) = (project.join("s.jsonl"), results.join("r.txt"));
    std::fs::write(&session, "synthetic").unwrap();
    std::fs::write(&result, "synthetic").unwrap();
    let wait = || std::thread::sleep(Duration::from_millis(60));
    wait();
    let known = lasting(&session).unwrap();
    assert_eq!(lasting(&session), Some(known));

    let unsettled_until = SystemTime::now() + Duration::from_secs(3);
    let whole = unsettled_until.duration_since(SystemTime::UNIX_EPOCH);
    let whole = SystemTime::UNIX_EPOCH + Duration::from_secs(whole.unwrap().as_secs());
    // Within two seconds of a time that only tells the second.
    for path in [&session, &result] {
        let before = std::fs::metadata(path).unwrap().modified().unwrap();
        set_modified(path, whole - Duration::from_secs(2));
        wait();
        assert_eq!(lasting(&session), None, "{path:?}");
        set_modified(path, before);
        wait();
        assert!(lasting(&session).is_some(), "{path:?}");
    }
    // The time is as it was, but not when the file changed.
    #[cfg(unix)]
    assert_ne!(lasting(&session), Some(known));
    #[cfg(not(unix))]
    assert_eq!(lasting(&session), Some(known));
}
