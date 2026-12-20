use super::*;

/// A tree with a directory link at the root (`alias` -> `real`) and one
/// below it (`real/linked` -> `outside`).
fn tree() -> (tempfile::TempDir, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    std::fs::create_dir_all(real.join("agents")).unwrap();
    std::fs::create_dir_all(temp.path().join("outside")).unwrap();
    std::os::unix::fs::symlink(&real, temp.path().join("alias")).unwrap();
    std::os::unix::fs::symlink(temp.path().join("outside"), real.join("linked")).unwrap();
    let real = real.canonicalize().unwrap();
    (temp, real)
}

#[test]
fn only_the_root_is_resolved_in_the_path_to_open() {
    let (temp, real) = tree();
    let root = temp.path().join("alias");
    assert_eq!(
        path_to_open(
            &telltale_discover::discovery::DiscoveryRoot::from(&root),
            &root.join("agents/store.sqlite")
        )
        .unwrap(),
        real.join("agents/store.sqlite")
    );
    // A link below the root stays in the path, for SQLite to refuse.
    assert_eq!(
        path_to_open(
            &telltale_discover::discovery::DiscoveryRoot::from(&root),
            &root.join("linked/store.sqlite")
        )
        .unwrap(),
        real.join("linked/store.sqlite")
    );
    assert_eq!(
        path_to_open(
            &telltale_discover::discovery::DiscoveryRoot::from(&root),
            &root.join("agents/../linked/store.sqlite")
        ),
        Err(AcquisitionError::BoundedSourceRead(
            BoundedReadError::NonRegularSource
        ))
    );
    let elsewhere = temp.path().join("outside/store.sqlite");
    assert_eq!(
        path_to_open(
            &telltale_discover::discovery::DiscoveryRoot::from(&root),
            &elsewhere
        )
        .unwrap(),
        elsewhere
    );
}

/// What the open sees if a directory below the root is replaced by a link
/// after the check: the store behind the link is not read.
#[test]
fn a_link_below_the_root_at_open_time_is_refused() {
    let (temp, real) = tree();
    let store = temp.path().join("outside/openclaw-agent.sqlite");
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
             event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB);",
        )
        .unwrap();
    let root = temp.path().join("alias");
    let opened = path_to_open(
        &telltale_discover::discovery::DiscoveryRoot::from(&root),
        &root.join("linked/openclaw-agent.sqlite"),
    )
    .unwrap();
    assert_eq!(opened, real.join("linked/openclaw-agent.sqlite"));
    let source = Source {
        client: ClientId::OpenClaw,
        kind: telltale_schema::clients::SourceKind::Sqlite,
        source_id: "openclaw.sqlite".to_owned(),
        path: opened,
    };
    assert_eq!(
        acquire_transcript(
            &source,
            AcquisitionOptions::new(
                telltale_schema::observation::ObservedAt::new("2026-11-29T00:00:00Z").unwrap()
            ),
            TranscriptReadOptions {
                root: None,
                max_source_bytes: 1024,
                session_id: Some("synthetic"),
                from_position: None,
            },
        )
        .map(|_| ()),
        Err(AcquisitionError::SourceRead)
    );
}
