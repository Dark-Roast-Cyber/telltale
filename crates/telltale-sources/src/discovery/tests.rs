//! Exercise the real supported registry through its compatibility entry points.

use crate::{clients::supported_clients, discovery};
use telltale_schema::clients::{ClientId, SourceKind};

#[test]
fn supported_registry_drives_shared_discovery_without_broadening_sources() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    for path in [
        ".codex/sessions/synthetic.jsonl",
        ".claude/projects/synthetic/session.jsonl",
        ".gemini/antigravity/brain/synthetic/transcript.jsonl",
        ".gemini/tmp/synthetic.json",
    ] {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"metadata only, not parsed").unwrap();
    }
    let sources = discovery::discover_sources(root.path()).unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].client, ClientId::Claude);
    assert_eq!(sources[1].client, ClientId::Codex);
    assert_eq!(sources[1].kind, SourceKind::Jsonl);
    assert_eq!(sources[1].source_id, "codex.sessions");
    assert_eq!(
        sources,
        telltale_discover::discovery::discover_sources(root.path(), supported_clients()).unwrap()
    );
    assert_eq!(
        sources,
        discovery::discover_sources_best_effort(root.path())
    );
    assert!(!discovery::is_fixture_root(root.path()));
    for source in &sources {
        let bounded =
            discovery::discover_sources_bounded(root.path(), source.client, 1024).unwrap();
        assert_eq!(bounded.as_slice(), std::slice::from_ref(source));
    }
}

#[test]
fn caller_owned_empty_registry_discovers_no_sources_or_watch_roots() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    std::fs::create_dir_all(root.path().join("codex/sessions")).unwrap();
    std::fs::write(root.path().join("codex/sessions/synthetic.jsonl"), b"{}").unwrap();
    assert!(
        telltale_discover::discovery::discover_sources(root.path(), &[])
            .unwrap()
            .is_empty()
    );
    assert!(telltale_discover::discovery::discover_watch_roots(root.path(), &[]).is_empty());
    assert!(!telltale_discover::discovery::is_fixture_root(
        root.path(),
        &[]
    ));
    assert!(discovery::is_fixture_root(root.path()));
}

/// Hook-journal identities are host-fed: a hooks state tree under the roots
/// every session source searches is never discovered as a source of any client.
#[test]
fn a_hooks_state_tree_is_never_discovered_as_a_hook_journal() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    for path in [
        ".claude/projects/synthetic/session.jsonl",
        ".claude/projects/hooks/sessions/synthetic-key/journal.jsonl",
        ".claude/projects/hooks/sessions/synthetic-key/window.jsonl",
        ".codex/sessions/hooks/sessions/synthetic-key/journal.jsonl",
        ".local/state/telltale/hooks/sessions/synthetic-key/journal.jsonl",
        ".local/state/telltale/hooks/sessions/synthetic-key/window.jsonl",
        "logs/copilot/hooks/sessions/synthetic-key/window.jsonl",
    ] {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"{}\n").unwrap();
    }
    let mut found = discovery::discover_sources(root.path()).unwrap();
    found.extend(discovery::discover_sources_best_effort(root.path()));
    for client in supported_clients() {
        found.extend(discovery::discover_sources_bounded(root.path(), client.id, 1024).unwrap());
    }
    assert!(!found.is_empty());
    let registered: Vec<&str> = supported_clients()
        .iter()
        .flat_map(|client| client.sources.iter().map(|source| source.id))
        .collect();
    for source in &found {
        assert!(
            !source.source_id.ends_with(".hooks"),
            "{}",
            source.source_id
        );
        assert!(registered.contains(&source.source_id.as_str()));
    }
}

/// With no relocation variable set, `--root "$HOME"` (what the scheduled scans
/// run) searches what the default root searches, for every source on every
/// platform. What the default root finds alone is outside this registry: the
/// MCP configuration of projects below `~/github` and `~/projects`.
#[test]
fn an_explicit_home_searches_the_default_locations_on_every_platform() {
    use telltale_discover::clients::PathRoot;
    use telltale_discover::discovery::{HostPlatform, ProfileRoots, source_search_roots_on};

    /// Searched only below an explicit root: it may itself be a data home.
    const INTENDED: &[(&str, &str)] = &[("opencode.sqlite", "opencode/opencode.db")];

    let home = std::path::Path::new("/synthetic/home");
    for platform in [
        HostPlatform::Linux,
        HostPlatform::Windows,
        HostPlatform::MacOs,
    ] {
        let mut profiles = vec![ProfileRoots::new(home)];
        if platform == HostPlatform::Windows {
            // Windows always sets it, to this directory unless redirected.
            profiles.push(
                ProfileRoots::new(home).with_setting("LOCALAPPDATA", home.join("AppData/Local")),
            );
        }
        let registry = &crate::clients::selected_registry(telltale_schema::clients::ClientId::ALL);
        for source in registry.iter().flat_map(|client| client.sources) {
            assert_ne!(
                source.root,
                PathRoot::ProjectLocal,
                "{}: the default root adds ~/github and ~/projects, an explicit root does not",
                source.id
            );
            let explicit = source_search_roots_on(platform, &home.into(), *source, registry);
            for profile in &profiles {
                let mut expected =
                    source_search_roots_on(platform, &profile.into(), *source, registry);
                expected.extend(
                    INTENDED
                        .iter()
                        .filter(|(id, _)| *id == source.id)
                        .map(|(_, path)| home.join(path)),
                );
                expected.sort_unstable();
                let mut explicit = explicit.clone();
                explicit.sort_unstable();
                assert_eq!(explicit, expected, "{} on {platform:?}", source.id);
            }
        }
    }
}

/// The same comparison through real files: one per source, and an OpenCode
/// channel database.
#[test]
fn an_explicit_home_finds_the_files_the_default_root_finds() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let home = root.path();
    let files = [
        ("codex.sessions", ".codex/sessions/2026/a.jsonl"),
        (
            "codex.archived_sessions",
            ".codex/archived_sessions/a.jsonl",
        ),
        ("codex.headless_sessions", ".codex/headless/a.jsonl"),
        ("claude.projects", ".claude/projects/p/a.jsonl"),
        ("openclaw.agents", ".openclaw/agents/main/sessions/a.jsonl"),
        (
            "openclaw.sqlite",
            ".openclaw/agents/main/agent/openclaw-agent.sqlite",
        ),
        ("qwen.projects", ".qwen/projects/p/chats/a.jsonl"),
        ("opencode.sqlite", ".local/share/opencode/opencode.db"),
        (
            "opencode.sqlite",
            ".local/share/opencode/opencode-stable.db",
        ),
        (
            "copilot.session_events",
            ".copilot/session-state/a/events.jsonl",
        ),
        ("pi.sessions", ".pi/agent/sessions/p/a.jsonl"),
    ];
    for (_, path) in files {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"synthetic metadata only").unwrap();
    }
    let found = |root: telltale_discover::discovery::DiscoveryRoot| {
        discovery::discover_sources(root)
            .unwrap()
            .into_iter()
            .map(|source| (source.source_id, source.path))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let explicit = found(home.into());
    let expected = files
        .iter()
        .map(|(id, path)| (id.to_string(), home.join(path)))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(explicit, expected);
    let covered = expected.iter().map(|(id, _)| id.as_str()).collect();
    let registered = supported_clients()
        .iter()
        .flat_map(|client| client.sources)
        .map(|source| source.id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(registered, covered, "every source needs a file here");

    let default = found(telltale_discover::discovery::ProfileRoots::new(home).into());
    assert_eq!(default, explicit);
}

/// A store of an experimental client is found only by a caller that names the
/// client, and naming it hides no supported store.
#[test]
fn an_experimental_store_is_found_only_when_its_client_is_named() {
    use crate::clients::{SourcePattern, experimental_clients, selected_registry};
    use telltale_discover::discovery::discover_sources_with_projects_for_clients;
    use telltale_schema::clients::ClientId;

    for client in experimental_clients() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let supported = home.join(".claude/projects/synthetic/session.jsonl");
        std::fs::create_dir_all(supported.parent().unwrap()).unwrap();
        std::fs::write(&supported, b"{}\n").unwrap();
        let store = discovery::source_search_root(home, client.sources[0]);
        let session = match client.sources[0].pattern {
            SourcePattern::ExtensionBelow { directories, .. } => {
                directories[0].replace('*', "synthetic") + "/session.jsonl"
            }
            SourcePattern::NestedPath(below) => format!("synthetic/{below}"),
            _ => "session.jsonl".to_owned(),
        };
        let session = store.join(session);
        std::fs::create_dir_all(session.parent().unwrap()).unwrap();
        std::fs::write(session, b"{}\n").unwrap();

        let found = |clients: &[ClientId]| {
            let registry = selected_registry(clients);
            discover_sources_with_projects_for_clients(home, clients, &[], &registry)
                .unwrap()
                .into_iter()
                .map(|source| source.client)
                .collect::<Vec<_>>()
        };
        let everything: Vec<_> = selected_registry(&[client.id])
            .iter()
            .map(|def| def.id)
            .collect();
        assert_eq!(found(&[]), [ClientId::Claude]);
        assert_eq!(found(&[client.id]), [client.id]);
        assert_eq!(found(&everything).len(), 2);
        assert_eq!(discovery::discover_sources(home).unwrap().len(), 1);
        assert_eq!(discovery::discover_sources_best_effort(home).len(), 1);

        assert!(!discovery::discover_watch_roots(home).contains(&store));
        assert!(!discovery::discover_watch_roots_for_clients(home, &[]).contains(&store));
        assert_eq!(
            discovery::discover_watch_roots_for_clients(home, &[client.id]),
            [store]
        );
    }
}
