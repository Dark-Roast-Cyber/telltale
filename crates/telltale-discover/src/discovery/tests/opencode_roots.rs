use super::*;
use telltale_schema::source::Source;

#[test]
fn discovers_host_style_opencode_sources_from_home_root() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path();
    let data_home = default_data_home(current_host_platform(), home).join("opencode");
    let data_home_relative = data_home
        .strip_prefix(home)
        .expect("data home relative path")
        .to_path_buf();
    fs::create_dir_all(&data_home).expect("data home");
    fs::write(data_home.join("opencode.db"), b"sqlite fixture").expect("sqlite fixture");

    let sources = discover_sources(home, supported_clients()).expect("discovery");
    let keys: HashSet<_> = sources
        .iter()
        .map(|source| {
            (
                source.client,
                source.kind,
                source
                    .path
                    .strip_prefix(home)
                    .expect("relative path")
                    .to_path_buf(),
            )
        })
        .collect();

    assert!(keys.contains(&(
        ClientId::OpenCode,
        SourceKind::Sqlite,
        data_home_relative.join("opencode.db")
    )));
}

#[test]
fn opencode_data_home_is_not_a_fixture_and_supports_bounded_discovery_and_watch() {
    let temp = tempdir().unwrap();
    let data_home = temp.path().join(".local/share");
    let db = data_home.join("opencode/opencode.db");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    fs::write(&db, b"synthetic metadata only").unwrap();
    assert!(!super::super::is_fixture_root(
        &data_home,
        supported_clients()
    ));
    let sources = discover_sources(&data_home, supported_clients()).unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].path, db);
    assert_eq!(
        super::super::discover_sources_bounded(
            &data_home,
            ClientId::OpenCode,
            1,
            supported_clients()
        )
        .unwrap(),
        sources
    );
    assert_eq!(
        discover_watch_roots_for_clients(&data_home, &[ClientId::OpenCode], supported_clients()),
        vec![db.parent().unwrap().to_path_buf()]
    );
    fs::write(data_home.join(".telltale-fixtures"), b"").unwrap();
    assert!(super::super::is_fixture_root(
        &data_home,
        supported_clients()
    ));
    assert_eq!(
        discover_sources(&data_home, supported_clients()).unwrap(),
        sources
    );
    assert!(super::super::is_fixture_root(
        &crate::test_fixture_path("session_stores"),
        supported_clients()
    ));
}

/// OpenCode writes here on every platform; macOS keeps no store in its
/// platform data home.
#[test]
fn explicit_home_finds_the_opencode_store_in_scans_bounded_discovery_and_watch() {
    let temp = tempdir().unwrap();
    let home = temp.path();
    let directory = home.join(".local/share/opencode");
    fs::create_dir_all(&directory).unwrap();
    for name in ["opencode.db", "opencode-stable.db"] {
        fs::write(directory.join(name), b"synthetic metadata only").unwrap();
    }

    let sources = discover_sources(home, supported_clients()).unwrap();
    assert_eq!(
        sources
            .iter()
            .map(|source| source.path.clone())
            .collect::<Vec<_>>(),
        [
            directory.join("opencode-stable.db"),
            directory.join("opencode.db")
        ]
    );
    assert_eq!(
        discover_sources_best_effort(home, supported_clients()),
        sources
    );
    // The default file, the directory, and each of its two entries.
    let bounded = |limit| {
        super::super::discover_sources_bounded(home, ClientId::OpenCode, limit, supported_clients())
    };
    assert_eq!(bounded(4).unwrap(), sources);
    assert_eq!(
        bounded(3),
        Err(super::super::BoundedDiscoveryError::LimitExceeded)
    );
    assert_eq!(
        discover_watch_roots_for_clients(home, &[ClientId::OpenCode], supported_clients()),
        vec![directory.clone()]
    );

    // Channel names count in that directory only, and never in fixtures.
    let data_home = home.join("opencode");
    fs::create_dir(&data_home).unwrap();
    for name in ["opencode.db", "opencode-stable.db"] {
        fs::write(data_home.join(name), b"synthetic metadata only").unwrap();
    }
    let paths = |root: &Path| {
        discover_sources(root, supported_clients())
            .unwrap()
            .into_iter()
            .map(|source| source.path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        paths(home),
        [
            directory.join("opencode-stable.db"),
            directory.join("opencode.db"),
            data_home.join("opencode.db"),
        ]
    );
    fs::write(home.join(".telltale-fixtures"), b"").unwrap();
    assert_eq!(paths(home), [data_home.join("opencode.db")]);
}

/// A channel store that another location or name links to is read once.
#[cfg(unix)]
#[test]
fn explicit_home_reads_a_linked_channel_store_once() {
    use std::os::unix::fs::symlink;
    let temp = tempdir().unwrap();
    let home = temp.path();
    let directory = home.join(".local/share/opencode");
    fs::create_dir_all(&directory).unwrap();
    let stable = directory.join("opencode-stable.db");
    fs::write(&stable, b"synthetic metadata only").unwrap();
    symlink(&stable, directory.join("opencode.db")).unwrap();
    symlink(&stable, directory.join("opencode-other.db")).unwrap();
    symlink(&directory, home.join("opencode")).unwrap();
    let sources = discover_sources(home, supported_clients()).unwrap();
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(
        fs::canonicalize(&sources[0].path).unwrap(),
        fs::canonicalize(&stable).unwrap()
    );
}

/// Two locations of an explicit root that name one store read it once, under
/// the location searched before the harness's own directory was, and watch
/// covers the directory SQLite writes to.
#[cfg(unix)]
#[test]
fn explicit_home_reads_a_linked_opencode_store_once() {
    use std::os::unix::fs::symlink;
    // The platform data home on macOS; elsewhere that is the harness's own
    // directory, so the data-home-root location is the alias.
    let (alias, kept) = if cfg!(target_os = "macos") {
        let alias = "Library/Application Support/opencode";
        (alias, alias)
    } else {
        ("opencode", ".local/share/opencode")
    };
    for link_directory in [true, false] {
        let temp = tempdir().unwrap();
        let home = temp.path();
        let directory = home.join(".local/share/opencode");
        let alias = home.join(alias);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("opencode.db"), b"synthetic metadata only").unwrap();
        fs::create_dir_all(alias.parent().unwrap()).unwrap();
        if link_directory {
            symlink(&directory, &alias).unwrap();
        } else {
            fs::create_dir(&alias).unwrap();
            symlink(directory.join("opencode.db"), alias.join("opencode.db")).unwrap();
        }
        let sources = discover_sources(home, supported_clients()).unwrap();
        assert_eq!(sources.len(), 1, "directory link: {link_directory}");
        assert_eq!(sources[0].path, home.join(kept).join("opencode.db"));
        assert!(
            discover_watch_roots_for_clients(home, &[ClientId::OpenCode], supported_clients())
                .contains(&directory)
        );
    }
}

#[test]
fn macos_explicit_home_searches_the_known_location_first() {
    let home = Path::new("/synthetic/home");
    assert_eq!(
        super::super::source_search_roots_on(
            HostPlatform::MacOs,
            &home.into(),
            lookup_source("opencode.sqlite").1,
            supported_clients()
        ),
        [
            "Library/Application Support/opencode/opencode.db",
            "opencode/opencode.db",
            ".local/share/opencode/opencode.db",
        ]
        .map(|path| home.join(path))
    );
}

#[cfg(windows)]
#[test]
fn windows_opencode_home_discovery_keeps_both_stores_and_watch_roots() {
    let temp = tempdir().unwrap();
    let stores = ["AppData/Local/opencode", ".local/share/opencode"]
        .map(|subpath| temp.path().join(subpath));
    for store in &stores {
        fs::create_dir_all(store).unwrap();
        fs::write(store.join("opencode.db"), b"synthetic metadata only").unwrap();
    }
    let sources = discover_sources(temp.path(), supported_clients()).unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(
        super::super::discover_sources_bounded(
            temp.path(),
            ClientId::OpenCode,
            4,
            supported_clients()
        )
        .unwrap(),
        sources
    );
    // Both files, then the directory searched for channel stores and its entry.
    assert_eq!(
        super::super::discover_sources_bounded(
            temp.path(),
            ClientId::OpenCode,
            3,
            supported_clients()
        ),
        Err(super::super::BoundedDiscoveryError::LimitExceeded)
    );
    let mut expected = stores.to_vec();
    expected.sort_unstable();
    assert_eq!(
        discover_watch_roots_for_clients(temp.path(), &[ClientId::OpenCode], supported_clients()),
        expected
    );
}

#[test]
fn opencode_channel_names_and_xdg_controls_are_exact() {
    let store = &crate::layout::opencode::STORE_FILES;
    for name in [
        "opencode.db",
        "opencode-stable.db",
        "opencode-Latest.db",
        "opencode-test_branch.1.db",
    ] {
        assert!(
            super::super::store_file_name(store, Path::new(name)),
            "{name}"
        );
    }
    for name in [
        "Opencode.db",
        "Opencode-stable.db",
        "opencode-.db",
        "opencode-a b.db",
        "opencode-stable.db-wal",
        "opencode-stable.db-shm",
        "opencode-stable.db.bak",
        "unrelated.db",
    ] {
        assert!(
            !super::super::store_file_name(store, Path::new(name)),
            "{name}"
        );
    }
    let home = Path::new("/synthetic/home");
    assert_eq!(
        super::super::store_data_directory(store, home, None),
        home.join(".local/share/opencode")
    );
    assert_eq!(
        super::super::store_data_directory(store, home, Some(Path::new(""))),
        home.join(".local/share/opencode")
    );
    assert_eq!(
        super::super::store_data_directory(store, home, Some(Path::new("/synthetic/xdg"))),
        Path::new("/synthetic/xdg/opencode")
    );
}

#[test]
fn opencode_channel_budget_counts_unmatched_directory_entries() {
    let temp = tempdir().unwrap();
    for index in 0..20 {
        fs::write(
            temp.path().join(format!("unrelated-{index}")),
            b"synthetic metadata only",
        )
        .unwrap();
    }
    let mut remaining = 10;
    assert_eq!(
        super::super::bounded_paths(
            temp.path(),
            &[],
            ClientId::OpenCode,
            lookup_source("opencode.sqlite").1,
            &mut remaining,
            1,
            Some(&crate::layout::opencode::STORE_FILES),
            &mut Vec::new()
        ),
        Err(super::super::BoundedDiscoveryError::LimitExceeded)
    );
    assert_eq!(remaining, 0);
}

#[cfg(unix)]
#[test]
fn opencode_explicit_root_retains_legacy_default_link_coordinates() {
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let data = home.join("opencode");
    fs::create_dir_all(&data).unwrap();
    let target = temp.path().join("synthetic.sqlite");
    fs::write(&target, b"synthetic metadata only").unwrap();
    let path = data.join("opencode.db");
    std::os::unix::fs::symlink(target, &path).unwrap();
    let sources = discover_sources(&home, supported_clients()).unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].path, path);
    assert_eq!(
        discover_sources_best_effort(&home, supported_clients()),
        sources
    );
    assert_eq!(
        discover_watch_roots_for_clients(&home, &[ClientId::OpenCode], supported_clients()),
        vec![data]
    );
    assert_eq!(
        super::super::discover_sources_bounded(
            &home,
            ClientId::OpenCode,
            16384,
            supported_clients()
        ),
        Err(super::super::BoundedDiscoveryError::SymlinkRoot)
    );
}

#[test]
fn store_file_watch_selects_exact_store_file_sources_and_ignores_env_for_explicit_roots() {
    let temp = tempdir().unwrap();
    let watch = |clients: &[ClientId]| {
        super::super::store_file_watch(temp.path(), clients, supported_clients()).unwrap()
    };
    assert_eq!(watch(&[]).clients, [ClientId::OpenCode]);
    assert_eq!(
        watch(&[ClientId::Codex, ClientId::OpenCode]).clients,
        [ClientId::OpenCode]
    );
    let codex = watch(&[ClientId::Codex]);
    assert_eq!(codex, super::super::StoreFileWatch::default());
    let all = watch(&[]);
    assert_eq!(all.override_path, None);
    assert!(all.data_directories.is_empty());

    let source = |client, source_id: &str| Source {
        client,
        kind: SourceKind::Sqlite,
        source_id: source_id.into(),
        path: temp.path().join("store.db"),
    };
    assert!(super::super::is_store_file_source(&source(
        ClientId::OpenCode,
        "opencode.sqlite"
    )));
    for (client, source_id) in [
        (ClientId::Codex, "opencode.sqlite"),
        (ClientId::OpenCode, "opencode.other"),
        (ClientId::OpenCode, "OpenCode.sqlite"),
        (ClientId::OpenClaw, "openclaw.sqlite"),
    ] {
        assert!(
            !super::super::is_store_file_source(&source(client, source_id)),
            "{client:?} {source_id}"
        );
    }
}
