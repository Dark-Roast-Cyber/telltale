//! Antigravity's configuration file: the opt-in, its own limits and the server keys
//! that only it has.

use std::fs;

use tempfile::tempdir;

use crate::mcp;
use telltale_schema::clients::ClientId;

/// Antigravity's file is read only for a caller that names the client.
#[test]
fn the_antigravity_config_is_read_only_on_opt_in() {
    let home = tempdir().unwrap();
    let directory = home.path().join(".gemini/config");
    fs::create_dir_all(&directory).unwrap();
    let config = serde_json::json!({"mcpServers": {"synthetic": {"command": "synthetic"}}});
    fs::write(directory.join("mcp_config.json"), config.to_string()).unwrap();
    let read =
        |clients: &[ClientId]| mcp::acquire_mcp_inventory_for_clients(home.path(), &[], clients);
    assert!(read(&[]).is_empty());
    assert!(read(&[ClientId::Claude, ClientId::Cursor]).is_empty());
    let found = read(&[ClientId::Antigravity]);
    assert_eq!(found.len(), 1);
    let servers = found[0].servers.as_ref().unwrap();
    assert_eq!(servers[0].source_id, "antigravity.mcp_config");
}

/// Other clients that use up their limits leave it its own.
#[test]
fn the_antigravity_config_has_limits_of_its_own() {
    let home = tempdir().unwrap();
    let servers = |count: usize| {
        let entry = |at| {
            (
                format!("s{at}"),
                serde_json::json!({"command": "synthetic"}),
            )
        };
        let servers: serde_json::Map<_, _> = (0..count).map(entry).collect();
        serde_json::json!({"mcpServers": servers}).to_string()
    };
    let workspaces = [home.path().join("github")];
    for at in 0..64 {
        for file in [".mcp.json", ".cursor/mcp.json"] {
            let path = workspaces[0].join(format!("project-{at}")).join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, servers(8)).unwrap();
        }
    }
    let directory = home.path().join(".gemini/config");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("mcp_config.json"), servers(200)).unwrap();
    let clients = [ClientId::Cursor, ClientId::Antigravity];
    let found = mcp::acquire_mcp_inventory_for_clients(home.path(), &workspaces, &clients);
    let (own, others): (Vec<_>, Vec<_>) = found
        .iter()
        .partition(|config| config.source.client == ClientId::Antigravity);
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].servers.as_ref().unwrap().len(), 200);
    assert!(others.iter().any(|config| config.servers.is_err()));
}

/// The same server entry read for a client that has the added keys and for
/// every client that does not, whose results they must not change.
#[test]
fn added_server_keys_are_read_only_for_the_client_that_has_them() {
    let raw = serde_json::json!({"mcpServers": {
        "remote": {"serverUrl": "https://user:secret@one.invalid/mcp", "headers": {"A": "secret"}},
        "both": {"serverUrl": "https://one.invalid/mcp", "url": "https://two.invalid/mcp"},
        "plain": {"url": "https://two.invalid/mcp", "tools": ["listed"]},
        "limited": {"command": "node", "enabledTools": ["b", "a"], "tools": {"hidden": {}}},
        "named": {"command": "node", "enabledTools": [], "tools": {"b": {"eager": true}, "a": {}}},
    }})
    .to_string();
    let read = |definition: &mcp::McpConfigDef| {
        let config = mcp::DiscoveredMcpConfig {
            client: definition.client,
            id: definition.id,
            path: "synthetic".into(),
            format: definition.format,
            keys: definition.keys,
        };
        mcp::parse_mcp_config_text(&config, &raw, 256)
            .into_iter()
            .map(|server| {
                let host = server.url_host.unwrap_or_default();
                let tools = server.declared_tools.join(",");
                (server.server_name, host, tools, server.supported)
            })
            .collect::<Vec<_>>()
    };
    let row = |name: &str, host: &str, tools: &str, supported| {
        (
            name.to_owned(),
            host.to_owned(),
            tools.to_owned(),
            supported,
        )
    };
    let json = mcp::MCP_CONFIGS
        .iter()
        .filter(|definition| definition.format == mcp::ConfigFormat::Json);
    let (added, common): (Vec<&mcp::McpConfigDef>, Vec<_>) =
        json.partition(|definition| definition.keys != mcp::COMMON_KEYS);
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].client, ClientId::Antigravity);
    assert_eq!(
        read(added[0]),
        [
            row("both", "one.invalid", "", true),
            row("limited", "", "a,b", true),
            row("named", "", "a,b", true),
            row("plain", "two.invalid", "listed", true),
            row("remote", "one.invalid", "", true),
        ]
    );
    assert_eq!(common.len(), 6);
    for definition in common {
        assert_eq!(
            read(definition),
            [
                row("both", "two.invalid", "", true),
                row("limited", "", "", true),
                row("named", "", "", true),
                row("plain", "two.invalid", "listed", true),
                row("remote", "", "", false),
            ],
            "{}",
            definition.id
        );
    }
}
