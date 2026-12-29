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
    stamp.lasting(Some(Reach::Any))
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
        stamp.reach_of(&opened).is_ok()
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
        stamp().unwrap().lasting(None)
    };
    let known = lasting();
    assert!(known.is_some());
    assert_eq!(lasting(), known);
    of("copy", 4096);
    std::fs::rename(path.with_file_name("copy"), path.with_file_name("s.db-shm")).unwrap();
    assert_ne!(lasting(), known);
}

/// What a source names counts as read only if each file was then what the stamp holds:
/// the same file, or none.
#[test]
fn what_a_source_names_must_be_as_it_was_stamped() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().canonicalize().unwrap();
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    let write = |path: PathBuf, text: &str| {
        std::fs::write(&path, text).unwrap();
        path
    };
    let session = write(project.join("s.jsonl"), "synthetic");
    let result = write(results.join("r.txt"), "synthetic");
    let elsewhere = write(project.join("elsewhere.txt"), "synthetic");
    let gone = results.join("gone.txt");
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "synthetic".to_string(),
        path: session.clone(),
    };
    let stamp = stamps(&index_of([source])).into_values().next();
    let stamp = stamp.unwrap().unwrap();
    let open = |path: &Path| std::fs::File::open(path).unwrap();
    let (file, saved, other) = (open(&session), open(&result), open(&elsewhere));
    let read = |more: &[Read<'_>]| {
        let mut opened = Opened::default();
        opened.add(Read::File(&session, &file));
        more.iter().for_each(|read| opened.add(*read));
        stamp.reach_of(&opened)
    };
    let (own, any) = (Reach::Own, Reach::Any);
    let named = Read::Named(&result, own);
    let named_gone = Read::Named(&gone, own);
    let is_open = Read::File(&result, &saved);
    assert_eq!(read(&[]), Ok(None));
    assert_eq!(read(&[named, is_open]), Ok(Some(own)));
    assert_eq!(read(&[Read::Named(&result, any), is_open]), Ok(Some(any)));
    assert_eq!(read(&[named_gone, Read::Absent(&gone)]), Ok(Some(own)));
    let size = |path, bytes| Read::Sized(path, own, bytes);
    assert_eq!(
        read(&[size(&result, Some(9)), named, is_open]),
        Ok(Some(own))
    );
    assert_eq!(read(&[size(&gone, None)]), Ok(Some(own)));
    for doubt in [
        // Nothing tells what became of it.
        &[named][..],
        &[named_gone],
        &[named, is_open, Read::Missed],
        // It was there when the stamp was taken, or was not.
        &[named, Read::Absent(&result)],
        &[named, is_open, named, Read::Absent(&result)],
        &[named_gone, Read::File(&gone, &saved)],
        // Another file by that name, and one that is not named.
        &[named, Read::File(&result, &other)],
        &[named, is_open, Read::File(&elsewhere, &other)],
        // The room that was planned for it is that of another file.
        &[size(&result, Some(8)), named, is_open],
        &[size(&result, None), named, is_open],
        &[size(&gone, Some(9)), named_gone, Read::Absent(&gone)],
    ] {
        assert_eq!(read(doubt), Err(InDoubt));
    }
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

/// A name can be too much like another, but never too little: some file system takes
/// each of these for the same.
#[test]
fn a_file_is_surely_missing_only_if_none_has_a_name_like_it() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let stamp = FileStamp::of(file.path()).unwrap().unwrap();
    let lacks = |there: &[&str], name: &str| {
        let results = Path::new("/projekt \u{e9}/s/tool-results");
        let files = there.iter().map(|name| FileStamp {
            path: results.join(name),
            ..stamp.clone()
        });
        let files = files.collect();
        let listing = Listing {
            files,
            ..Listing::default()
        };
        listing.surely_lacks(&results.join(name))
    };
    assert!(lacks(&[], "r.txt"));
    assert!(lacks(&["other.txt", "r.json", "rr.txt"], "r.txt"));
    for like in [
        "r.txt",
        "R.txt",
        "r.TXT",
        "r.txt.",
        "r.txt. ",
        "\u{ff52}.txt",
        "e\u{301}",
        "\u{212a}",
    ] {
        assert!(!lacks(&["other.txt", like], "r.txt"), "{like}");
    }
    assert!(!lacks(&["LONGNA~1.TXT"], "r.txt"));
    assert!(!lacks(&["other.txt"], "OTHER~1.TXT"));
}

/// The stored results of a session are looked at once, however many subagents it has.
#[test]
fn the_files_of_a_folder_are_listed_once_for_all_sources_of_a_session() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().canonicalize().unwrap();
    let subagents = project.join("s/subagents");
    std::fs::create_dir_all(&subagents).unwrap();
    std::fs::create_dir_all(project.join("s/tool-results")).unwrap();
    std::fs::write(project.join("s/tool-results/r.txt"), "text").unwrap();
    let transcripts = (0..50).map(|at| subagents.join(format!("agent-{at}.jsonl")));
    let transcripts = transcripts.chain([project.join("s.jsonl"), project.join("t.jsonl")]);
    let sources = transcripts.map(|path| {
        std::fs::write(&path, "{}").unwrap();
        Source {
            client: ClientId::Claude,
            kind: SourceKind::Jsonl,
            source_id: "synthetic".to_string(),
            path,
        }
    });
    let index = index_of(sources);
    LISTINGS.set(0);
    let stamps = stamps(&index);
    // Of the two sessions, and of all in the project.
    assert_eq!(LISTINGS.get(), 3);
    for (path, stamp) in stamps {
        let has_file = |reach| {
            let along = stamp.as_ref().unwrap().along.within(reach).unwrap();
            along.files.len() == 1
        };
        let is_of_s = !path.ends_with("t.jsonl");
        assert_eq!(
            (has_file(Reach::Own), has_file(Reach::Any)),
            (is_of_s, true)
        );
    }
}
