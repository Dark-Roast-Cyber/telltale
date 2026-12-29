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
    // A marker hides no store of the harness, a channel's alone included.
    fs::write(home.join(".telltale-fixtures"), b"").unwrap();
    assert_eq!(paths(home).len(), 3);
    fs::remove_file(directory.join("opencode.db")).unwrap();
    assert_eq!(paths(home).len(), 2);
    fs::remove_dir_all(&directory).unwrap();
    assert_eq!(paths(home), [data_home.join("opencode.db")]);
}

/// SQLite creates and removes its sidecars at any time, so one that is listed
/// can be gone before it is inspected.
#[cfg(unix)]
#[test]
fn bounded_discovery_survives_a_sidecar_that_vanishes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let temp = tempdir().unwrap();
    let home = temp.path();
    let directory = home.join(".local/share/opencode");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("opencode.db"), b"synthetic metadata only").unwrap();
    let done = AtomicBool::new(false);
    let results = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                for suffix in ["-wal", "-shm", "-journal"] {
                    let sidecar = directory.join(format!("opencode.db{suffix}"));
                    fs::write(&sidecar, b"").unwrap();
                    fs::remove_file(&sidecar).unwrap();
                }
            }
        });
        let results = (0..5_000)
            .map(|_| {
                super::super::discover_sources_bounded(
                    home,
                    ClientId::OpenCode,
                    16384,
                    supported_clients(),
                )
                .map(|sources| sources.len())
                .map_err(|error| format!("{error:?}"))
            })
            .collect::<HashSet<_>>();
        done.store(true, Ordering::Relaxed);
        results
    });
    assert_eq!(results, HashSet::from([Ok(1)]));
}

/// The default location keeps its name when it links to a channel store.
#[cfg(unix)]
#[test]
fn explicit_home_keeps_the_default_name_over_a_channel_name() {
    use std::os::unix::fs::symlink;
    let temp = tempdir().unwrap();
    let home = temp.path();
    let directory = home.join(".local/share/opencode");
    fs::create_dir_all(&directory).unwrap();
    let stable = directory.join("opencode-stable.db");
    fs::write(&stable, b"synthetic metadata only").unwrap();
    symlink(&stable, directory.join("opencode.db")).unwrap();
    symlink(&stable, directory.join("opencode-other.db")).unwrap();
    let paths = discover_sources(home, supported_clients())
        .unwrap()
        .into_iter()
        .map(|source| source.path)
        .collect::<Vec<_>>();
    assert_eq!(paths, [directory.join("opencode.db")]);
}

/// The locations an explicit root had before `.local/share/opencode` was
/// searched on every platform all keep their source, even when links make them
/// one file. Only what that directory adds is left out when one of them names
/// it already, and a linked directory adds no channel stores.
#[cfg(unix)]
#[test]
fn explicit_home_keeps_every_known_location_of_a_linked_store() {
    use std::os::unix::fs::symlink;
    const OWN: &str = ".local/share/opencode";
    const MAC: &str = "Library/Application Support/opencode";
    const WINDOWS: &str = "AppData/Local/opencode";
    let expected = |platform: HostPlatform, real: &str, alias: &str| {
        let known: &[&str] = match platform {
            HostPlatform::Linux => &[OWN, "opencode"],
            HostPlatform::MacOs => &[MAC, "opencode"],
            HostPlatform::Windows => &[OWN, WINDOWS, "opencode"],
        };
        let mut paths = known
            .iter()
            .filter(|location| [real, alias].contains(location))
            .map(|location| format!("{location}/opencode.db"))
            .collect::<Vec<_>>();
        if paths.is_empty() {
            paths.push(format!("{OWN}/opencode.db"));
        }
        if real == OWN {
            paths.push(format!("{OWN}/opencode-stable.db"));
        }
        paths.sort_unstable();
        paths
    };
    for (real, alias) in [
        (OWN, "opencode"),
        ("opencode", OWN),
        (OWN, MAC),
        (MAC, OWN),
        (OWN, WINDOWS),
        (WINDOWS, OWN),
    ] {
        for link_directory in [true, false] {
            let temp = tempdir().unwrap();
            let home = temp.path();
            fs::create_dir_all(home.join(real)).unwrap();
            for name in ["opencode.db", "opencode-stable.db"] {
                fs::write(home.join(real).join(name), b"synthetic metadata only").unwrap();
            }
            fs::create_dir_all(home.join(alias).parent().unwrap()).unwrap();
            if link_directory {
                symlink(home.join(real), home.join(alias)).unwrap();
            } else {
                fs::create_dir(home.join(alias)).unwrap();
                symlink(
                    home.join(real).join("opencode.db"),
                    home.join(alias).join("opencode.db"),
                )
                .unwrap();
            }
            let relative = |sources: Vec<Source>| {
                let mut paths = sources
                    .into_iter()
                    .map(|source| {
                        let path = source.path.strip_prefix(home).unwrap();
                        path.to_str().unwrap().to_owned()
                    })
                    .collect::<Vec<_>>();
                paths.sort_unstable();
                paths
            };
            assert_eq!(
                relative(discover_sources(home, supported_clients()).unwrap()),
                expected(current_host_platform(), real, alias),
                "{alias} links to {real}, directory: {link_directory}"
            );
            let (client, source_def) = lookup_source("opencode.sqlite");
            for platform in [
                HostPlatform::Linux,
                HostPlatform::MacOs,
                HostPlatform::Windows,
            ] {
                let sources = super::super::explicit_store_sources(
                    platform,
                    &home.into(),
                    client,
                    source_def,
                    &crate::layout::opencode::STORE_FILES,
                    &super::super::DiscoveryContext {
                        root: home,
                        source_id: source_def.id,
                    },
                    DiscoveryMode::Checked,
                );
                assert_eq!(
                    relative(sources.unwrap()),
                    expected(platform, real, alias),
                    "{platform:?}: {alias} links to {real}, directory: {link_directory}"
                );
            }
        }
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
