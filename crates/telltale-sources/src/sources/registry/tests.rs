use crate::install_inventory::AgentInstallDef;
use crate::sources::registry::{
    builtin_client_defs, builtin_install_defs, experimental_client_defs,
};
use telltale_schema::clients::{ClientId, NativeSource, SourceKind};

use crate::clients::{PathRoot, SourcePattern};

/// Exhaustive regression snapshot of the per-agent install evidence
/// definitions collected through the registry. This test must fail if any
/// agent id, signal list, or ordering changes. Ordering feeds the install
/// inventory snapshot hash, so a reorder would re-emit inventory events on
/// hosts with unchanged installs.
#[test]
fn install_defs_match_expected_snapshot() {
    let expected: &[AgentInstallDef] = &[
        AgentInstallDef {
            agent: "codex",
            executables: &["codex"],
            node_packages: &["@openai/codex"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
        AgentInstallDef {
            agent: "claude",
            executables: &["claude"],
            node_packages: &["@anthropic-ai/claude-code"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
        AgentInstallDef {
            agent: "openclaw",
            executables: &["openclaw"],
            node_packages: &["openclaw"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
        AgentInstallDef {
            agent: "qwen",
            executables: &["qwen"],
            node_packages: &["@qwen-code/qwen-code"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
        AgentInstallDef {
            agent: "opencode",
            executables: &["opencode"],
            node_packages: &["opencode-ai"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
        AgentInstallDef {
            agent: "copilot",
            executables: &["copilot"],
            node_packages: &["@github/copilot"],
            extension_ids: &["github.copilot", "github.copilot-chat"],
            global_storage_ids: &["github.copilot", "github.copilot-chat"],
        },
        AgentInstallDef {
            agent: "pi",
            executables: &["pi"],
            node_packages: &["@earendil-works/pi-coding-agent"],
            extension_ids: &[],
            global_storage_ids: &[],
        },
    ];

    assert_eq!(builtin_install_defs(), expected);
}

/// Install definitions must stay aligned with the client registry order so
/// the inventory snapshot hash is stable across the adapter migration.
#[test]
fn install_defs_follow_client_registry_order() {
    let clients = builtin_client_defs();
    let installs = builtin_install_defs();
    assert_eq!(clients.len(), installs.len());
    for (client, install) in clients.iter().zip(installs) {
        assert_eq!(
            client.id.as_str(),
            install.agent,
            "install def order diverges from client registry order"
        );
    }
}

/// The two registries together list exactly the schema's native source
/// identities, in order, so each identity and each client is in one of them. A
/// client in both would be read without an opt-in.
#[test]
fn the_registries_share_out_the_native_sources() {
    let clients: Vec<_> = builtin_client_defs()
        .iter()
        .chain(experimental_client_defs())
        .map(|client| client.id)
        .collect();
    assert_eq!(clients, ClientId::ALL);
    let registered: Vec<_> = builtin_client_defs()
        .iter()
        .chain(experimental_client_defs())
        .flat_map(|client| {
            client
                .sources
                .iter()
                .map(move |source| (client.id, source.id))
        })
        .collect();
    let native: Vec<_> = NativeSource::ALL
        .iter()
        .map(|source| (source.client(), source.source_id()))
        .collect();
    assert_eq!(registered, native);
}

/// Two sources that share a fixture directory would both read a file in it.
#[test]
fn an_experimental_source_has_locations_of_its_own() {
    for source in experimental_client_defs()
        .iter()
        .flat_map(|def| def.sources)
    {
        for other in builtin_client_defs().iter().flat_map(|def| def.sources) {
            assert_ne!(source.id, other.id);
            assert_ne!(source.fixture_relative_path, other.fixture_relative_path);
            assert_ne!(
                (source.root, source.relative_path),
                (other.root, other.relative_path)
            );
        }
    }
}

/// Exhaustive regression snapshot of the built-in source registry. This test
/// must fail if any client id, display name, source count, or source metadata
/// changes.
#[test]
fn registry_matches_expected_snapshot() {
    let clients = builtin_client_defs();
    assert_eq!(clients.len(), 7, "expected seven built-in clients");

    assert_client(clients, 0, ClientId::Codex, "Codex", 3);
    assert_source(
        clients[0].sources[0],
        "codex.sessions",
        SourceKind::Jsonl,
        PathRoot::CodexHome,
        "sessions",
        "codex/sessions",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );
    assert_source(
        clients[0].sources[1],
        "codex.archived_sessions",
        SourceKind::ArchivedJsonl,
        PathRoot::CodexHome,
        "archived_sessions",
        "codex/archived_sessions",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );
    assert_source(
        clients[0].sources[2],
        "codex.headless_sessions",
        SourceKind::HeadlessJsonl,
        PathRoot::CodexHome,
        "headless",
        "codex/headless",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );
    assert_client(clients, 1, ClientId::Claude, "Claude Code", 1);
    assert_source(
        clients[1].sources[0],
        "claude.projects",
        SourceKind::Jsonl,
        PathRoot::Home,
        ".claude/projects",
        "claude/projects",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );

    assert_client(clients, 2, ClientId::OpenClaw, "OpenClaw", 2);
    assert_source(
        clients[2].sources[0],
        "openclaw.agents",
        SourceKind::Jsonl,
        PathRoot::Home,
        ".openclaw/agents",
        "openclaw/agents",
        SourcePattern::FileNameContainsExcept {
            contains: ".jsonl",
            excluded_suffix: ".zst",
            excluded_hex32_after: &[".jsonl.deleted.", ".jsonl.reset."],
        },
        true,
        None,
    );
    assert_source(
        clients[2].sources[1],
        "openclaw.sqlite",
        SourceKind::Sqlite,
        PathRoot::Home,
        ".openclaw/agents",
        "openclaw/agents",
        SourcePattern::ExactFile("openclaw-agent.sqlite"),
        true,
        None,
    );

    assert_client(clients, 3, ClientId::Qwen, "Qwen CLI", 1);
    assert_source(
        clients[3].sources[0],
        "qwen.projects",
        SourceKind::Jsonl,
        PathRoot::Home,
        ".qwen/projects",
        "qwen/projects",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );

    assert_client(clients, 4, ClientId::OpenCode, "OpenCode", 1);
    assert_source(
        clients[4].sources[0],
        "opencode.sqlite",
        SourceKind::Sqlite,
        PathRoot::DataHome,
        "opencode/opencode.db",
        "opencode/opencode.db",
        SourcePattern::ExactFile("opencode.db"),
        false,
        None,
    );
    assert_client(clients, 5, ClientId::Copilot, "GitHub Copilot", 1);
    assert_source(
        clients[5].sources[0],
        "copilot.session_events",
        SourceKind::Jsonl,
        PathRoot::Home,
        ".copilot/session-state",
        "copilot/session-state",
        SourcePattern::NestedFile("events.jsonl"),
        true,
        None,
    );
    assert_client(clients, 6, ClientId::Pi, "Pi", 1);
    assert_source(
        clients[6].sources[0],
        "pi.sessions",
        SourceKind::Jsonl,
        PathRoot::Home,
        ".pi/agent/sessions",
        "pi/sessions",
        SourcePattern::Extension("jsonl"),
        true,
        None,
    );
}

fn assert_client(
    clients: &[crate::clients::ClientDef],
    index: usize,
    expected_id: ClientId,
    expected_display_name: &str,
    expected_source_count: usize,
) {
    let client = &clients[index];
    assert_eq!(
        client.id, expected_id,
        "client at index {index} has unexpected id"
    );
    assert_eq!(
        client.display_name, expected_display_name,
        "client at index {index} has unexpected display_name"
    );
    assert_eq!(
        client.sources.len(),
        expected_source_count,
        "client {expected_id:?} has unexpected source count"
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_source(
    source: crate::clients::ClientSourceDef,
    expected_id: &str,
    expected_kind: SourceKind,
    expected_root: PathRoot,
    expected_relative_path: &str,
    expected_fixture_relative_path: &str,
    expected_pattern: SourcePattern,
    expected_recursive: bool,
    expected_project_relative_path: Option<&str>,
) {
    assert_eq!(source.id, expected_id, "unexpected source id");
    assert_eq!(
        source.kind, expected_kind,
        "source {expected_id} has unexpected kind"
    );
    assert_eq!(
        source.root, expected_root,
        "source {expected_id} has unexpected root"
    );
    assert_eq!(
        source.relative_path, expected_relative_path,
        "source {expected_id} has unexpected relative_path"
    );
    assert_eq!(
        source.fixture_relative_path, expected_fixture_relative_path,
        "source {expected_id} has unexpected fixture_relative_path"
    );
    assert_eq!(
        source.pattern, expected_pattern,
        "source {expected_id} has unexpected pattern"
    );
    assert_eq!(
        source.recursive, expected_recursive,
        "source {expected_id} has unexpected recursive flag"
    );
    assert_eq!(
        source.project_relative_path, expected_project_relative_path,
        "source {expected_id} has unexpected project_relative_path"
    );
}
