use super::*;

#[test]
fn discovers_codex_and_opencode_fixture_sources() {
    let sources = discover_sources(
        crate::test_fixture_path("session_stores"),
        supported_clients(),
    )
    .expect("discovery");

    let keys: HashSet<_> = sources
        .iter()
        .map(|source| {
            (
                source.client,
                source.kind,
                source.path.file_name().and_then(|name| name.to_str()),
            )
        })
        .collect();

    assert!(keys.contains(&(ClientId::Codex, SourceKind::Jsonl, Some("session-a.jsonl"))));
    assert!(keys.contains(&(ClientId::Claude, SourceKind::Jsonl, Some("session-a.jsonl"))));
    assert!(keys.contains(&(
        ClientId::OpenClaw,
        SourceKind::Jsonl,
        Some("session-a.jsonl.deleted")
    )));
    assert!(keys.contains(&(ClientId::Qwen, SourceKind::Jsonl, Some("session-a.jsonl"))));
    assert!(keys.contains(&(
        ClientId::Codex,
        SourceKind::ArchivedJsonl,
        Some("session-b.jsonl")
    )));
    assert!(keys.contains(&(
        ClientId::Codex,
        SourceKind::HeadlessJsonl,
        Some("headless-a.jsonl")
    )));
    assert!(keys.contains(&(ClientId::OpenCode, SourceKind::Sqlite, Some("opencode.db"))));
}

#[test]
fn discovers_all_nested_project_local_watch_roots() {
    let temp = tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let first = workspace.join("org-a/repo-a/logs/copilot");
    let second = workspace.join("org-b/repo-b/logs/copilot");
    fs::create_dir_all(&first).expect("first copilot dir");
    fs::create_dir_all(&second).expect("second copilot dir");

    let projects = vec![crate::projects::ProjectDef {
        name: "workspace".to_string(),
        path: workspace,
    }];
    let roots = discover_watch_roots_with_projects(
        std::path::Path::new("."),
        &[ClientId::Copilot],
        &projects,
        supported_clients(),
    );

    assert!(roots.contains(&first));
    assert!(roots.contains(&second));
}

#[test]
fn discovers_existing_fixture_watch_roots() {
    let roots = discover_watch_roots(
        crate::test_fixture_path("session_stores"),
        supported_clients(),
    );
    let fixture_root = Path::new("tests").join("fixtures").join("session_stores");

    assert!(
        roots
            .iter()
            .any(|path| path.ends_with(fixture_root.join("codex").join("sessions")))
    );
    assert!(
        roots
            .iter()
            .any(|path| path.ends_with(fixture_root.join("opencode")))
    );
}

#[test]
fn filters_fixture_watch_roots_by_client() {
    let roots = discover_watch_roots_for_clients(
        crate::test_fixture_path("session_stores"),
        &[ClientId::Claude],
        supported_clients(),
    );
    let fixture_root = Path::new("tests").join("fixtures").join("session_stores");

    assert!(!roots.is_empty());
    assert!(
        roots
            .iter()
            .all(|path| path.ends_with(fixture_root.join("claude").join("projects")))
    );
}

#[test]
fn resolves_linux_roots_from_context() {
    let context = RootResolutionContext {
        home: PathBuf::from("/home/tester"),
        replaced_roots: vec![(PathRoot::CodexHome, PathBuf::from("/srv/codex"))],
        data_home: Some(PathBuf::from("/xdg/data")),
    };

    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::Home),
        PathBuf::from("/home/tester")
    );
    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::CodexHome),
        PathBuf::from("/srv/codex")
    );
    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::DataHome),
        PathBuf::from("/xdg/data")
    );
}

#[test]
fn resolves_macos_default_roots_from_context() {
    let home = PathBuf::from("/Users/tester");
    let context = RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: Some(default_data_home(HostPlatform::MacOs, &home)),
    };

    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::CodexHome),
        PathBuf::from("/Users/tester/.codex")
    );
    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::DataHome),
        PathBuf::from("/Users/tester/Library/Application Support")
    );
}

#[test]
fn resolves_windows_default_roots_from_context() {
    let home = PathBuf::from(r#"C:\Users\tester"#);
    let context = RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: Some(default_data_home(HostPlatform::Windows, &home)),
    };

    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::CodexHome),
        PathBuf::from(r#"C:\Users\tester/.codex"#)
    );
    assert_eq!(
        resolve_path_root_from_context(&context, PathRoot::DataHome),
        PathBuf::from(r#"C:\Users\tester/AppData/Local"#)
    );
}

#[test]
fn discovers_windows_codex_source_candidates() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("Users/tester");
    let codex_home = home.join(".codex");
    let context = RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: Some(home.join("AppData/Local")),
    };

    fs::create_dir_all(codex_home.join("sessions/2026/05")).expect("codex sessions dir");
    fs::create_dir_all(codex_home.join("archived_sessions")).expect("codex archived dir");
    fs::create_dir_all(codex_home.join("headless")).expect("codex headless dir");
    fs::write(codex_home.join("sessions/2026/05/session-a.jsonl"), b"{}\n")
        .expect("codex session fixture");
    fs::write(
        codex_home.join("archived_sessions/session-b.jsonl"),
        b"{}\n",
    )
    .expect("codex archived fixture");
    fs::write(codex_home.join("headless/headless-a.jsonl"), b"{}\n")
        .expect("codex headless fixture");

    let source_ids = [
        "codex.sessions",
        "codex.archived_sessions",
        "codex.headless_sessions",
    ];
    let sources = source_ids
        .into_iter()
        .flat_map(|source_id| {
            let (client, source_def) = lookup_source(source_id);
            discover_source_from_context(&context, client, source_def)
        })
        .collect::<Vec<_>>();
    let keys: HashSet<_> = sources
        .iter()
        .map(|source| {
            (
                source.client,
                source.kind,
                source
                    .path
                    .strip_prefix(&home)
                    .expect("relative path")
                    .to_path_buf(),
            )
        })
        .collect();

    assert!(keys.contains(&(
        ClientId::Codex,
        SourceKind::Jsonl,
        PathBuf::from(".codex/sessions/2026/05/session-a.jsonl")
    )));
    assert!(keys.contains(&(
        ClientId::Codex,
        SourceKind::ArchivedJsonl,
        PathBuf::from(".codex/archived_sessions/session-b.jsonl")
    )));
    assert!(keys.contains(&(
        ClientId::Codex,
        SourceKind::HeadlessJsonl,
        PathBuf::from(".codex/headless/headless-a.jsonl")
    )));
}

#[test]
fn resolves_confirmed_macos_source_candidates() {
    let home = PathBuf::from("/Users/tester");
    let context = RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: Some(default_data_home(HostPlatform::MacOs, &home)),
    };

    let lookup = |id: &str| lookup_source(id).1;

    assert_eq!(
        source_search_root_from_context(&context, lookup("codex.sessions")),
        PathBuf::from("/Users/tester/.codex/sessions")
    );
    assert_eq!(
        source_search_root_from_context(&context, lookup("claude.projects")),
        PathBuf::from("/Users/tester/.claude/projects")
    );
    assert_eq!(
        source_search_root_from_context(&context, lookup("qwen.projects")),
        PathBuf::from("/Users/tester/.qwen/projects")
    );
    assert_eq!(
        source_search_root_from_context(&context, lookup("openclaw.agents")),
        PathBuf::from("/Users/tester/.openclaw/agents")
    );
    assert_eq!(
        source_search_root_from_context(&context, lookup("opencode.sqlite")),
        PathBuf::from("/Users/tester/Library/Application Support/opencode/opencode.db")
    );
}

const CONFIG_DIR: &[Relocation] = &[Relocation {
    variable: "CLAUDE_CONFIG_DIR",
    relative_path: "projects",
    expands_home: false,
}];

const SESSION_DIRS: &[Relocation] = &[
    Relocation {
        variable: "SESSION_DIR",
        relative_path: "",
        expands_home: true,
    },
    Relocation {
        variable: "AGENT_DIR",
        relative_path: "sessions",
        expands_home: true,
    },
];

fn env<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
    move |name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).into())
    }
}

#[test]
fn relocation_variables_add_roots_after_the_default() {
    use super::super::relocated_search_roots;
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let default = home.join(".claude/projects");
    let relocated = temp.path().join("relocated");
    let relocated_text = relocated.to_str().unwrap();

    assert_eq!(
        relocated_search_roots(default.clone(), CONFIG_DIR, &home, env(&[])),
        vec![default.clone()]
    );
    assert_eq!(
        relocated_search_roots(
            default.clone(),
            CONFIG_DIR,
            &home,
            env(&[("CLAUDE_CONFIG_DIR", "")])
        ),
        vec![default.clone()]
    );
    assert_eq!(
        relocated_search_roots(
            default.clone(),
            CONFIG_DIR,
            &home,
            env(&[("CLAUDE_CONFIG_DIR", relocated_text)])
        ),
        vec![default.clone(), relocated.join("projects")]
    );
    // A relocation naming the default directory, spelled differently, is one root.
    fs::create_dir_all(&default).unwrap();
    let alias = home.join(".claude/../.claude");
    assert_eq!(
        relocated_search_roots(
            default.clone(),
            CONFIG_DIR,
            &home,
            env(&[("CLAUDE_CONFIG_DIR", alias.to_str().unwrap())])
        ),
        vec![default]
    );
}

#[test]
fn every_set_relocation_variable_is_searched_in_registry_order() {
    use super::super::relocated_search_roots;
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let default = home.join(".pi/agent/sessions");
    let sessions = temp.path().join("flat-sessions");
    let agent = temp.path().join("agent");
    assert_eq!(
        relocated_search_roots(
            default.clone(),
            SESSION_DIRS,
            &home,
            env(&[
                ("AGENT_DIR", agent.to_str().unwrap()),
                ("SESSION_DIR", sessions.to_str().unwrap()),
            ])
        ),
        // An empty relative path names the variable's own directory.
        vec![default, sessions, agent.join("sessions")]
    );
}

#[test]
fn relocation_values_expand_home_only_when_the_harness_does() {
    use super::super::relocated_search_roots;
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let default = home.join("default");
    for (value, expected) in [
        ("~", home.clone()),
        ("~/moved", home.join("moved")),
        ("~\\moved", home.join("moved")),
        ("~//moved", home.join("moved")),
    ] {
        assert_eq!(
            relocated_search_roots(
                default.clone(),
                SESSION_DIRS,
                &home,
                env(&[("SESSION_DIR", value)])
            ),
            vec![default.clone(), expected],
            "{value}"
        );
    }
    // Without expansion, and for any value still relative, the working
    // directory the harness would resolve against is unknown: no root.
    for value in ["~/moved", "relative/dir", "~user/dir", "./x"] {
        assert_eq!(
            relocated_search_roots(
                default.clone(),
                CONFIG_DIR,
                &home,
                env(&[("CLAUDE_CONFIG_DIR", value)])
            ),
            vec![default.clone()],
            "{value}"
        );
    }
    assert_eq!(
        relocated_search_roots(
            default.clone(),
            SESSION_DIRS,
            &home,
            env(&[("SESSION_DIR", "relative/dir")])
        ),
        vec![default.clone()]
    );
}

#[test]
fn explicit_root_ignores_claude_config_dir() {
    let (_, def) = lookup_source("claude.projects");
    let temp = tempdir().unwrap();
    // Environment-independent: an explicit root never consults the variable.
    assert_eq!(
        super::super::source_search_roots(&temp.path().into(), def, supported_clients()),
        vec![temp.path().join(".claude/projects")]
    );
}

#[test]
fn excluded_archive_names_are_not_sources_in_either_walk() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let sessions = home.join(".openclaw/agents/main/sessions");
    fs::create_dir_all(sessions.join("cold")).expect("sessions dir");
    for name in [
        "session-a.jsonl",
        "session-b.jsonl.deleted.2026-10-13T00-00-00.000Z",
        "session-c.jsonl.deleted.2026-10-13T00-00-00.000Z.zst",
        "session-d.jsonl.reset.2026-10-13T00-00-00.000Z.zst",
        "session-e.jsonl.reset.2026-10-13T00-00-00.000Z.0123456789abcdef0123456789abcdef.zst",
        "cold/session-f.jsonl.zst",
        "session-g.zst.jsonl",
        // Plain archives of agent-store rows, and the staged copy of one,
        // carry a generation.
        "session-h.jsonl.deleted.2026-10-13T00-00-00.000Z.0123456789abcdef0123456789abcdef",
        "session-i.jsonl.reset.2026-10-13T00-00-00Z.0123456789abcdef0123456789abcdef",
        "session-j.jsonl.deleted.2026-10-13T00-00-00.000Z.0123456789abcdef0123456789abcdef.01234567-89ab-4def-8123-456789abcdef.jsonl-stage",
        // Not a generation: too short, not lowercase hexadecimal, or not
        // after an archive reason.
        "session-k.jsonl.deleted.2026-10-13T00-00-00.000Z.0123456789abcdef",
        "session-l.jsonl.reset.2026-10-13T00-00-00.000Z.0123456789ABCDEF0123456789ABCDEF",
        "session-m.jsonl.0123456789abcdef0123456789abcdef",
        "0123456789abcdef0123456789abcdef.jsonl.deleted.2026-10-13T00-00-00.000Z",
    ] {
        fs::write(sessions.join(name), b"{}\n").expect("session file");
    }
    let expected = [
        "0123456789abcdef0123456789abcdef.jsonl.deleted.2026-10-13T00-00-00.000Z",
        "session-a.jsonl",
        "session-b.jsonl.deleted.2026-10-13T00-00-00.000Z",
        "session-g.zst.jsonl",
        "session-k.jsonl.deleted.2026-10-13T00-00-00.000Z.0123456789abcdef",
        "session-l.jsonl.reset.2026-10-13T00-00-00.000Z.0123456789ABCDEF0123456789ABCDEF",
        "session-m.jsonl.0123456789abcdef0123456789abcdef",
    ];
    let names = |sources: Vec<telltale_schema::source::Source>| {
        let mut names: Vec<_> = sources
            .iter()
            .map(|source| {
                source
                    .path
                    .strip_prefix(&sessions)
                    .expect("under sessions")
                    .to_str()
                    .expect("utf-8 name")
                    .to_owned()
            })
            .collect();
        names.sort_unstable();
        names
    };

    let (client, source_def) = lookup_source("openclaw.agents");
    let context = RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: None,
    };
    assert_eq!(
        names(discover_source_from_context(&context, client, source_def)),
        expected
    );
    assert_eq!(
        names(
            crate::discovery::discover_sources_bounded(
                &home,
                ClientId::OpenClaw,
                1024,
                supported_clients()
            )
            .expect("bounded discovery")
        ),
        expected
    );
}

/// A file at one path in each child directory: not the same name elsewhere,
/// not a neighbour, and not through a link at any level.
#[test]
fn nested_paths_are_found_only_where_the_pattern_says() {
    use super::super::{
        BoundedDiscoveryError, DiscoveryContext, SourcePattern, bounded_paths,
        discover_matching_paths,
    };
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("store");
    let file = |path: &str| {
        let path = store.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{}\n").unwrap();
        path
    };
    let found = [file("a/x/y/log.jsonl"), file("b/x/y/log.jsonl")];
    for other in [
        "log.jsonl",
        "x/y/log.jsonl",
        "a/log.jsonl",
        "a/x/y/z/log.jsonl",
        "a/x/y/other.jsonl",
        "a/copy/x/y/log.jsonl",
    ] {
        file(other);
    }
    fs::create_dir_all(store.join("directory/x/y/log.jsonl")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(store.join("a"), store.join("link")).unwrap();
        fs::create_dir_all(store.join("c")).unwrap();
        symlink(store.join("a/x"), store.join("c/x")).unwrap();
        fs::create_dir_all(store.join("d/x/y")).unwrap();
        symlink(&found[0], store.join("d/x/y/log.jsonl")).unwrap();
    }
    let def = ClientSourceDef {
        id: "synthetic.nested",
        kind: SourceKind::Jsonl,
        root: PathRoot::Home,
        relative_path: "store",
        fixture_relative_path: "synthetic",
        pattern: SourcePattern::NestedPath("x/y/log.jsonl"),
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    };
    let context = DiscoveryContext {
        root: home.path(),
        source_id: def.id,
    };
    let listed =
        discover_matching_paths(&store, def.pattern, true, &context, DiscoveryMode::Checked);
    assert_eq!(listed.unwrap(), found);

    let bounded = |mut remaining: usize| {
        let mut sources = Vec::new();
        let anchors = [home.path().to_path_buf()];
        bounded_paths(
            &store,
            &anchors,
            ClientId::Pi,
            def,
            &mut remaining,
            0,
            None,
            &mut sources,
        )
        .map(|()| {
            let mut paths: Vec<_> = sources.into_iter().map(|source| source.path).collect();
            paths.sort_unstable();
            paths
        })
    };
    assert_eq!(bounded(1_000).unwrap(), found);
    assert!(matches!(
        bounded(3),
        Err(BoundedDiscoveryError::LimitExceeded)
    ));
}

/// Files at any depth, but only below the directories the pattern names: not
/// below one of the same name deeper in the store, and not through a link.
#[test]
fn an_extension_is_found_only_below_the_directories_the_pattern_says() {
    use super::super::{
        BoundedDiscoveryError, DiscoveryContext, SourcePattern, bounded_paths,
        discover_matching_paths,
    };
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("store");
    let file = |path: &str| {
        let path = store.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{}\n").unwrap();
        path
    };
    let found = [
        file("a/kept/log.jsonl"),
        file("a/kept/x/y/log.jsonl"),
        file("a/team/b/kept/log.jsonl"),
    ];
    for other in [
        "log.jsonl",
        "kept/log.jsonl",
        "a/log.jsonl",
        "a/kept/log.txt",
        "a/files/kept/log.jsonl",
        "a/files/b/kept/log.jsonl",
        "a/team/b/files/kept/log.jsonl",
        "a/team/b/files/a/kept/log.jsonl",
    ] {
        file(other);
    }
    file("b/kept");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(store.join("a"), store.join("link")).unwrap();
        fs::create_dir_all(store.join("c")).unwrap();
        symlink(store.join("a/kept"), store.join("c/kept")).unwrap();
        fs::create_dir_all(store.join("d/kept")).unwrap();
        symlink(store.join("a/kept/x"), store.join("d/kept/x")).unwrap();
        symlink(&found[0], store.join("d/kept/log.jsonl")).unwrap();
    }
    let def = ClientSourceDef {
        id: "synthetic.below",
        kind: SourceKind::Jsonl,
        root: PathRoot::Home,
        relative_path: "store",
        fixture_relative_path: "synthetic",
        pattern: SourcePattern::ExtensionBelow {
            directories: &["*/kept", "*/team/*/kept"],
            extension: "jsonl",
        },
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    };
    let context = DiscoveryContext {
        root: home.path(),
        source_id: def.id,
    };
    let listed =
        discover_matching_paths(&store, def.pattern, true, &context, DiscoveryMode::Checked);
    assert_eq!(listed.unwrap(), found);

    let bounded = |mut remaining: usize| {
        let mut sources = Vec::new();
        let anchors = [home.path().to_path_buf()];
        bounded_paths(
            &store,
            &anchors,
            ClientId::Pi,
            def,
            &mut remaining,
            32,
            None,
            &mut sources,
        )
        .map(|()| {
            let mut paths: Vec<_> = sources.into_iter().map(|source| source.path).collect();
            paths.sort_unstable();
            paths
        })
    };
    assert_eq!(bounded(1_000).unwrap(), found);
    assert!(matches!(
        bounded(3),
        Err(BoundedDiscoveryError::LimitExceeded)
    ));
}
