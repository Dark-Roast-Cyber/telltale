//! Static MCP configuration acquisition, separate from session-source acquisition.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;
use walkdir::WalkDir;

use crate::clients::{ClientDef, experimental_clients, supported_clients};
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::event::{PrivacySanitizer, SanitizationContext, path_hash};
use telltale_schema::source::Source;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ConfigFormat {
    Json,
    Toml,
}

/// The server keys a client's configuration has beside the common ones.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct ServerKeys {
    /// The remote URL, read before `url`.
    url: Option<&'static str>,
    /// The only tools the client offers from the server, when not empty.
    enabled_tools: Option<&'static str>,
    /// `tools` may be an object keyed by tool name.
    tools_by_name: bool,
}

const COMMON_KEYS: ServerKeys = ServerKeys {
    url: None,
    enabled_tools: None,
    tools_by_name: false,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct McpConfigDef {
    client: ClientId,
    id: &'static str,
    relative_path: &'static str,
    format: ConfigFormat,
    keys: ServerKeys,
}

/// Raw host-local configuration metadata, not a construction-sanitized observation.
/// `Debug` shows only how much the configuration holds, and a hash of the server's name.
#[derive(Clone, Eq, PartialEq)]
pub struct McpServerInventory {
    /// The client that owns the configuration.
    pub client: ClientId,
    /// The configuration's source ID, such as `codex.mcp_config`.
    pub source_id: String,
    /// The configuration file path.
    pub path: PathBuf,
    /// The configured server name.
    pub server_name: String,
    /// The configured transport, when declared.
    pub transport: Option<String>,
    /// The server's command, when declared.
    pub command: Option<String>,
    /// The server's package, when one can be read from its command.
    pub package: Option<String>,
    /// The host of the server's URL, when declared.
    pub url_host: Option<String>,
    /// Number of configured arguments.
    pub arg_count: usize,
    /// Configured environment variable names; never their values.
    pub env_keys: Vec<String>,
    /// Tool names the configuration declares.
    pub declared_tools: Vec<String>,
    /// Whether Telltale could read the server's entry.
    pub supported: bool,
    /// Why the entry could not be read, when it could not.
    pub unsupported_reason: Option<String>,
}

impl std::fmt::Debug for McpServerInventory {
    /// Leaves out what the configuration says, which can be a path or anything else. The
    /// server's name is shown as a hash.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = telltale_schema::event::id_for_logs("mcp-server", &self.server_name);
        formatter
            .debug_struct("McpServerInventory")
            .field("client", &self.client)
            .field("source_id", &self.source_id)
            .field("server_name", &name)
            .field("arg_count", &self.arg_count)
            .field("env_key_count", &self.env_keys.len())
            .field("declared_tool_count", &self.declared_tools.len())
            .field("supported", &self.supported)
            .field("unsupported_reason", &self.unsupported_reason)
            .finish_non_exhaustive()
    }
}

/// Known configuration files. One of an experimental client is read only for a
/// caller that names the client (see [`acquire_mcp_inventory_for_clients`]).
const MCP_CONFIGS: &[McpConfigDef] = &[
    McpConfigDef {
        client: ClientId::Codex,
        id: "codex.mcp_config",
        relative_path: ".codex/config.toml",
        format: ConfigFormat::Toml,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::Claude,
        id: "claude.user_mcp_config",
        relative_path: ".claude.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::Claude,
        id: "claude.project_mcp_config",
        relative_path: ".mcp.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::OpenCode,
        id: "opencode.mcp_config",
        relative_path: ".config/opencode/opencode.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::OpenClaw,
        id: "openclaw.mcp_config",
        relative_path: ".openclaw/config.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::Qwen,
        id: "qwen.mcp_config",
        relative_path: ".qwen/settings.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    // https://antigravity.google/docs/mcp.md (read 2026-12-30). A file with
    // comments or trailing commas, which the harness accepts, is reported as
    // `invalid_json_mcp_config`.
    McpConfigDef {
        client: ClientId::Antigravity,
        id: "antigravity.mcp_config",
        relative_path: ".gemini/config/mcp_config.json",
        format: ConfigFormat::Json,
        keys: ServerKeys {
            url: Some("serverUrl"),
            enabled_tools: Some("enabledTools"),
            tools_by_name: true,
        },
    },
    McpConfigDef {
        client: ClientId::Cursor,
        id: "cursor.mcp_config",
        relative_path: ".cursor/mcp.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
];

/// Files looked for in the workspaces, by how their path ends, under the same
/// opt-in.
const WORKSPACE_MCP_CONFIGS: &[McpConfigDef] = &[
    McpConfigDef {
        client: ClientId::Claude,
        id: "claude.workspace_mcp_config",
        relative_path: ".mcp.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
    McpConfigDef {
        client: ClientId::Cursor,
        id: "cursor.workspace_mcp_config",
        relative_path: ".cursor/mcp.json",
        format: ConfigFormat::Json,
        keys: COMMON_KEYS,
    },
];

/// The files in `configs` of the clients in `registry`.
fn configs_of<'a>(
    configs: &'a [McpConfigDef],
    registry: &[ClientDef],
) -> impl Iterator<Item = &'a McpConfigDef> {
    configs
        .iter()
        .filter(move |def| registry.iter().any(|client| client.id == def.client))
}

/// Local caller configuration; paths are deliberately not serializable telemetry.
/// `Debug` leaves the path out.
#[derive(Clone)]
pub struct McpConfigInput {
    client: ClientId,
    source_id: String,
    path: PathBuf,
}

impl std::fmt::Debug for McpConfigInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpConfigInput")
            .field("client", &self.client)
            .field("source_id", &self.source_id)
            .finish_non_exhaustive()
    }
}

impl McpConfigInput {
    /// One configuration file to read, with its client and source ID.
    pub fn new(client: ClientId, source_id: impl Into<String>, path: PathBuf) -> Self {
        Self {
            client,
            source_id: source_id.into(),
            path,
        }
    }
    /// The client that owns the file.
    pub fn client(&self) -> ClientId {
        self.client
    }
    /// The file's source ID.
    pub fn source_id(&self) -> &str {
        &self.source_id
    }
    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Explicit files or the known fixed paths only. Neither mode walks workspaces.
#[derive(Clone)]
#[non_exhaustive]
pub enum McpInventoryInput {
    /// Read exactly these files.
    Configs(Vec<McpConfigInput>),
    /// Read the known configuration paths under this home directory.
    FixedRoot(PathBuf),
}

impl std::fmt::Debug for McpInventoryInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configs(configs) => formatter.debug_tuple("Configs").field(configs).finish(),
            Self::FixedRoot(_) => formatter.debug_struct("FixedRoot").finish_non_exhaustive(),
        }
    }
}

/// Whether an inventory observation describes a server or a failure.
#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum McpInventoryState {
    /// A server Telltale could read.
    Supported,
    /// A server entry Telltale could not read.
    Unsupported,
    /// A configuration that could not be read; see `reason`.
    Error,
}

/// Immutable, construction-sanitized static inventory; never contains a raw path,
/// argument, environment key/value, declared tool name, or complete URL.
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize)]
#[non_exhaustive]
pub struct McpInventoryObservation {
    #[serde(serialize_with = "serialize_inventory_client")]
    client: ClientId,
    source_id: String,
    config_path_hash: String,
    server_name: Option<String>,
    transport: Option<String>,
    command: Option<String>,
    package: Option<String>,
    url_host: Option<String>,
    arg_count: usize,
    env_key_count: usize,
    declared_tool_count: usize,
    state: McpInventoryState,
    reason: Option<&'static str>,
}

impl McpInventoryObservation {
    /// The client that owns the configuration.
    pub fn client(&self) -> ClientId {
        self.client
    }
    /// The configuration's source ID.
    pub fn source_id(&self) -> &str {
        &self.source_id
    }
    /// Hash of the configuration path; see [`path_hash`].
    pub fn config_path_hash(&self) -> &str {
        &self.config_path_hash
    }
    /// The sanitized server name, when the observation is a server.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
    /// The sanitized transport, when declared.
    pub fn transport(&self) -> Option<&str> {
        self.transport.as_deref()
    }
    /// The sanitized command name, when declared.
    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }
    /// The sanitized package, when one can be read.
    pub fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }
    /// The sanitized URL host, when declared.
    pub fn url_host(&self) -> Option<&str> {
        self.url_host.as_deref()
    }
    /// Number of configured arguments.
    pub fn arg_count(&self) -> usize {
        self.arg_count
    }
    /// Number of configured environment variables.
    pub fn env_key_count(&self) -> usize {
        self.env_key_count
    }
    /// Number of declared tools.
    pub fn declared_tool_count(&self) -> usize {
        self.declared_tool_count
    }
    /// Whether this is a server or a failure.
    pub fn state(&self) -> McpInventoryState {
        self.state
    }
    /// The closed reason for an unsupported server or error.
    pub fn reason(&self) -> Option<&'static str> {
        self.reason
    }
}

/// Static local configuration reads only; no commands, network, or workspace walk.
/// Explicit invalid identities and file failures remain visible as bounded errors.
/// At most 64 configs and 256 server/error observations are processed, plus one
/// content-free exhaustion observation. Accepted content is at most 1 MiB per
/// file. Each read reserves at most 1 MiB + 1 byte, including the overrun probe,
/// capped by the remaining 4 MiB budget. A failed read restores that reservation
/// because the reader returns no bytes; only accepted bytes stay charged.
pub fn collect_mcp_inventory(input: &McpInventoryInput) -> Vec<McpInventoryObservation> {
    let configs: Vec<McpConfigInput> = match input {
        McpInventoryInput::Configs(configs) => configs.iter().take(65).cloned().collect(),
        McpInventoryInput::FixedRoot(root) => configs_of(MCP_CONFIGS, supported_clients())
            .filter_map(|def| {
                let path = root.join(def.relative_path);
                path.symlink_metadata()
                    .is_ok()
                    .then(|| McpConfigInput::new(def.client, def.id, path))
            })
            .collect(),
    };
    let mut observations = Vec::new();
    let mut remaining_bytes = 4 * 1024 * 1024;
    for (index, input) in configs.into_iter().enumerate() {
        let definition = MCP_CONFIGS
            .iter()
            .chain(WORKSPACE_MCP_CONFIGS)
            .find(|def| def.client == input.client && def.id == input.source_id);
        let mut base = McpInventoryObservation {
            client: input.client,
            source_id: definition
                .map(|_| input.source_id.clone())
                .unwrap_or_else(|| "unsupported_mcp_source".into()),
            config_path_hash: path_hash(&input.path),
            server_name: None,
            transport: None,
            command: None,
            package: None,
            url_host: None,
            arg_count: 0,
            env_key_count: 0,
            declared_tool_count: 0,
            state: McpInventoryState::Error,
            reason: None,
        };
        if index == 64 || observations.len() == 256 || remaining_bytes == 0 {
            base.reason = Some("mcp_inventory_limit_exceeded");
            observations.push(base);
            break;
        }
        let Some(definition) = definition else {
            base.reason = Some("unsupported_mcp_source_identity");
            observations.push(base);
            continue;
        };
        let config = DiscoveredMcpConfig {
            client: input.client,
            id: definition.id,
            path: input.path,
            format: definition.format,
            keys: definition.keys,
        };
        let parsed = read_mcp_config(&config, &mut remaining_bytes, 256 - observations.len());
        match parsed {
            Err(reason) => {
                base.reason = Some(reason);
                observations.push(base);
            }
            Ok(servers) => {
                for server in servers {
                    let mut observation = base.clone();
                    observation.server_name = Some(safe_inventory_text(&server.server_name));
                    observation.transport = server.transport.as_deref().map(safe_inventory_text);
                    observation.command = server.command.as_deref().map(|command| {
                        // A command identity, never the configured command line.
                        safe_command_identity(command)
                    });
                    observation.package = server.package.as_deref().map(safe_package_identity);
                    observation.url_host = server.url_host.as_deref().map(safe_inventory_text);
                    observation.arg_count = server.arg_count;
                    observation.env_key_count = server.env_keys.len();
                    observation.declared_tool_count = server.declared_tools.len();
                    observation.state = if server.supported {
                        McpInventoryState::Supported
                    } else {
                        McpInventoryState::Unsupported
                    };
                    observation.reason = match server.unsupported_reason.as_deref() {
                        Some("invalid_json_mcp_config") => Some("invalid_json_mcp_config"),
                        Some("unsupported_toml_mcp_syntax") => Some("unsupported_toml_mcp_syntax"),
                        Some("mcp_server_limit_exceeded") => {
                            observation.state = McpInventoryState::Error;
                            Some("mcp_inventory_limit_exceeded")
                        }
                        Some("server_definition_not_object") => {
                            Some("server_definition_not_object")
                        }
                        Some(_) => Some("missing_command_or_url"),
                        None => None,
                    };
                    observations.push(observation);
                    if server.unsupported_reason.as_deref() == Some("mcp_server_limit_exceeded") {
                        return observations;
                    }
                }
            }
        }
    }
    observations
}

fn is_url_shaped(value: &str) -> bool {
    let trimmed = value.trim().trim_matches(['\'', '"']);
    trimmed.contains("://") || trimmed.starts_with("//")
}

fn safe_command_identity(command: &str) -> String {
    let command = command.trim();
    if is_url_shaped(command) {
        return "[redacted-url]".into();
    }
    let executable = if let Some(quote @ ('\'' | '"')) = command.chars().next() {
        command[1..].split(quote).next().unwrap_or_default()
    } else {
        let first = command.split_whitespace().next().unwrap_or_default();
        if first.contains(['/', '\\']) && first.len() != command.len() {
            // Unquoted paths with spaces cannot be distinguished from command
            // lines without guessing; never expose an intermediate directory.
            return "[unrepresented-command]".into();
        }
        first
    };
    if is_url_shaped(executable) {
        return "[redacted-url]".into();
    }
    safe_inventory_text(executable.rsplit(['/', '\\']).next().unwrap_or_default())
}

fn safe_package_identity(package: &str) -> String {
    let package = package.trim();
    if is_url_shaped(package) {
        return "[redacted-url]".into();
    }
    // Scoped package names are identities; all other separators describe local
    // filesystem structure and must be reduced to a basename.
    if package.starts_with('@')
        && package.matches('/').count() == 1
        && package[1..]
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-' | '.'))
    {
        safe_inventory_text(package)
    } else {
        safe_command_identity(package)
    }
}

fn safe_inventory_text(value: &str) -> String {
    let sanitized = PrivacySanitizer::sanitize(SanitizationContext::Summary, value);
    if value.contains("://") || sanitized.contains("://") {
        return "[redacted-url]".into();
    }
    sanitized
}

fn serialize_inventory_client<S: serde::Serializer>(
    client: &ClientId,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(client.as_str())
}

/// One configuration outcome in discovery order. Raw inventory stays host-local.
pub struct McpConfigInventory {
    pub source: Source,
    pub servers: Result<Vec<McpServerInventory>, &'static str>,
}

/// Acquire scan inventory once, including bounded workspace discovery.
/// Unlike `collect_mcp_inventory`, this preserves the Event3/usage TOML policy.
pub fn acquire_mcp_inventory(root: &Path) -> Vec<McpConfigInventory> {
    let workspaces = if root.is_dir() {
        vec![root.to_path_buf()]
    } else {
        Vec::new()
    };
    acquire_mcp_inventory_with_workspaces(root, &workspaces)
}

/// Acquire known configuration files under `root`, walking only the workspace
/// roots selected by the caller. In particular, a home-directory scan root is
/// not itself authorization to enumerate personal directories for MCP files.
pub fn acquire_mcp_inventory_with_workspaces(
    root: &Path,
    workspace_roots: &[PathBuf],
) -> Vec<McpConfigInventory> {
    acquire_mcp_inventory_for_clients(root, workspace_roots, &[])
}

/// [`acquire_mcp_inventory_with_workspaces`], followed by the files of each
/// experimental client that `clients` names. `clients` limits no supported
/// client: whose servers a call can reach does not depend on which sessions are
/// read. Each experimental client is acquired by itself, with limits of its own,
/// so what is found of the supported ones does not depend on an opt-in.
pub fn acquire_mcp_inventory_for_clients(
    root: &Path,
    workspace_roots: &[PathBuf],
    clients: &[ClientId],
) -> Vec<McpConfigInventory> {
    let mut result = acquire_configs_of(supported_clients(), root, workspace_roots);
    for client in experimental_clients() {
        if clients.contains(&client.id) {
            let registry = std::slice::from_ref(client);
            result.extend(acquire_configs_of(registry, root, workspace_roots));
        }
    }
    result
}

/// The files of the clients in `registry`, under one set of limits.
fn acquire_configs_of(
    registry: &[ClientDef],
    root: &Path,
    workspace_roots: &[PathBuf],
) -> Vec<McpConfigInventory> {
    let mut result = Vec::new();
    let (configs, discovery_error) =
        discover_mcp_configs_in_workspaces(root, workspace_roots, registry);
    if let Some(reason) = discovery_error
        && let Some(workspace) = configs_of(WORKSPACE_MCP_CONFIGS, registry).next()
    {
        result.push(McpConfigInventory {
            source: Source {
                client: workspace.client,
                kind: SourceKind::Json,
                source_id: workspace.id.into(),
                path: root.into(),
            },
            servers: Err(reason),
        });
    }
    let mut remaining_bytes = 4 * 1024 * 1024;
    let mut server_count = 0;
    for config in configs {
        let source = Source {
            client: config.client,
            kind: SourceKind::Json,
            source_id: config.id.to_string(),
            path: config.path.clone(),
        };
        let servers = match read_mcp_config(&config, &mut remaining_bytes, 256 - server_count) {
            Ok(mut inventory) => {
                if config.format == ConfigFormat::Toml {
                    // Preserve the established Event3/usage-inference contract.
                    for server in &mut inventory {
                        server.declared_tools.clear();
                    }
                }
                if inventory.iter().any(|server| {
                    server.unsupported_reason.as_deref() == Some("mcp_server_limit_exceeded")
                }) {
                    Err("mcp_inventory_limit_exceeded")
                } else {
                    server_count += inventory.len();
                    Ok(inventory)
                }
            }
            Err(reason) => Err(reason),
        };
        result.push(McpConfigInventory { source, servers });
    }
    result
}

#[derive(Debug)]
struct DiscoveredMcpConfig {
    client: ClientId,
    id: &'static str,
    path: PathBuf,
    format: ConfigFormat,
    keys: ServerKeys,
}

#[cfg(test)]
fn discover_mcp_configs(root: &Path) -> (Vec<DiscoveredMcpConfig>, Option<&'static str>) {
    discover_mcp_configs_in_workspaces(root, &[root.to_path_buf()], supported_clients())
}

fn discover_mcp_configs_in_workspaces(
    root: &Path,
    workspace_roots: &[PathBuf],
    registry: &[ClientDef],
) -> (Vec<DiscoveredMcpConfig>, Option<&'static str>) {
    let mut configs = configs_of(MCP_CONFIGS, registry)
        .filter_map(|definition| {
            let path = root.join(definition.relative_path);
            path.symlink_metadata()
                .is_ok()
                .then_some(DiscoveredMcpConfig {
                    client: definition.client,
                    id: definition.id,
                    path,
                    format: definition.format,
                    keys: definition.keys,
                })
        })
        .collect::<Vec<_>>();
    let fixed_count = configs.len();
    let mut discovery_error = None;
    let mut workspace_roots = workspace_roots.to_vec();
    workspace_roots.sort();
    workspace_roots.dedup();
    let workspace_configs: Vec<_> = configs_of(WORKSPACE_MCP_CONFIGS, registry).collect();
    if workspace_configs.is_empty() {
        workspace_roots.clear();
    }
    let mut visited_entries = 0;
    'workspaces: for workspace_root in workspace_roots {
        // Count every visited entry, including errors and irrelevant files. Do
        // not sort directory entries: WalkDir sorting would allocate before the
        // shared cap. Never fall back to walking the home/session scan root.
        for entry in WalkDir::new(workspace_root).max_depth(4) {
            if visited_entries == 10_000 {
                discovery_error = Some("mcp_traversal_limit_exceeded");
                break 'workspaces;
            }
            visited_entries += 1;
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    discovery_error = Some("mcp_discovery_unreadable");
                    break 'workspaces;
                }
            };
            let Some(definition) = workspace_configs
                .iter()
                .find(|definition| entry.path().ends_with(definition.relative_path))
            else {
                continue;
            };
            if configs.iter().any(|config| config.path == entry.path()) {
                continue;
            }
            if configs.len() == 64 {
                discovery_error = Some("mcp_inventory_limit_exceeded");
                break 'workspaces;
            }
            configs.push(DiscoveredMcpConfig {
                client: definition.client,
                id: definition.id,
                path: entry.into_path(),
                format: definition.format,
                keys: definition.keys,
            });
        }
    }
    if discovery_error.is_some() {
        // Keep independently acquired fixed paths. An incomplete filesystem walk
        // must not choose an arbitrary traversal-order subset for usage inference.
        configs.truncate(fixed_count);
    }
    configs.sort_by(|left, right| {
        (
            left.client.as_str(),
            left.path.to_string_lossy().to_string(),
            left.id,
        )
            .cmp(&(
                right.client.as_str(),
                right.path.to_string_lossy().to_string(),
                right.id,
            ))
    });
    configs.dedup_by(|left, right| left.client == right.client && left.path == right.path);
    (configs, discovery_error)
}

fn read_mcp_config(
    config: &DiscoveredMcpConfig,
    remaining_bytes: &mut usize,
    server_limit: usize,
) -> Result<Vec<McpServerInventory>, &'static str> {
    if *remaining_bytes == 0 {
        return Err("mcp_inventory_limit_exceeded");
    }
    let allowance = (*remaining_bytes).min(1024 * 1024 + 1);
    *remaining_bytes -= allowance;
    let bytes = match crate::source_read::bounded_file_bytes(&config.path, allowance - 1) {
        Ok(bytes) => bytes,
        Err(error) => {
            *remaining_bytes += allowance;
            return Err(error.code());
        }
    };
    *remaining_bytes += allowance - bytes.len();
    let raw = std::str::from_utf8(&bytes).map_err(|_| "malformed_source")?;
    Ok(parse_mcp_config_text(config, raw, server_limit))
}

fn parse_mcp_config_text(
    config: &DiscoveredMcpConfig,
    raw: &str,
    server_limit: usize,
) -> Vec<McpServerInventory> {
    let mut inventory = match config.format {
        ConfigFormat::Json => parse_json_mcp_config(config, raw, server_limit),
        ConfigFormat::Toml => parse_toml_mcp_config_limited(config, raw, server_limit),
    };
    inventory.sort_by(|left, right| left.server_name.cmp(&right.server_name));
    inventory
}

fn parse_json_mcp_config(
    config: &DiscoveredMcpConfig,
    raw: &str,
    server_limit: usize,
) -> Vec<McpServerInventory> {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return vec![unsupported_inventory(
            config,
            "unknown",
            "invalid_json_mcp_config",
        )];
    };
    let Some(servers) = find_mcp_servers_object(&value) else {
        return Vec::new();
    };
    if servers.len() > server_limit {
        return vec![unsupported_inventory(
            config,
            "unknown",
            "mcp_server_limit_exceeded",
        )];
    }

    servers
        .iter()
        .filter_map(|(name, definition)| {
            definition
                .as_object()
                .map(|object| inventory_from_json_server(config, name, object))
                .or_else(|| {
                    Some(unsupported_inventory(
                        config,
                        name,
                        "server_definition_not_object",
                    ))
                })
        })
        .collect()
}

fn find_mcp_servers_object(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    let mcp = value.get("mcp");
    let nested = mcp
        .and_then(|mcp| mcp.get("servers"))
        .and_then(Value::as_object)
        // A direct server can itself be named `servers`. Its command/URL is
        // a string, whereas a nested map's entries are server definitions.
        .filter(|servers| {
            !["command", "url"]
                .iter()
                .any(|key| servers.get(*key).is_some_and(Value::is_string))
        });
    match value.get("mcpServers").or_else(|| value.get("mcp_servers")) {
        Some(servers) => servers.as_object().or(nested),
        None => nested.or_else(|| mcp.and_then(Value::as_object)),
    }
}

fn inventory_from_json_server(
    config: &DiscoveredMcpConfig,
    name: &str,
    object: &serde_json::Map<String, Value>,
) -> McpServerInventory {
    let command = string_value(object, "command");
    let url_host = (config.keys.url)
        .and_then(|key| string_value(object, key))
        .or_else(|| string_value(object, "url"))
        .and_then(|url| host_from_url(&url));
    let transport = string_value(object, "transport")
        .or_else(|| string_value(object, "type"))
        .or_else(|| url_host.as_ref().map(|_| "http".to_string()))
        .or_else(|| command.as_ref().map(|_| "stdio".to_string()));
    let args = object
        .get("args")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or_default();
    let env_keys = object
        .get("env")
        .and_then(Value::as_object)
        .map(|env| sorted_keys(env.keys()))
        .unwrap_or_default();
    let enabled_tools = (config.keys.enabled_tools)
        .map(|key| declared_tools(object.get(key)))
        .filter(|tools| !tools.is_empty());
    let declared_tools = match (enabled_tools, object.get("tools")) {
        (Some(tools), _) => tools,
        (None, Some(Value::Object(tools))) if config.keys.tools_by_name => {
            sorted_keys(tools.keys())
        }
        (None, tools) => declared_tools(tools),
    };
    let package = command
        .as_deref()
        .and_then(package_from_command)
        .or_else(|| {
            first_string_array_value(object.get("args")).and_then(|arg| package_from_arg(&arg))
        });
    let supported = command.is_some() || url_host.is_some();

    McpServerInventory {
        client: config.client,
        source_id: config.id.to_string(),
        path: config.path.clone(),
        server_name: name.to_string(),
        transport,
        command,
        package,
        url_host,
        arg_count: args,
        env_keys,
        declared_tools,
        supported,
        unsupported_reason: (!supported).then_some("missing_command_or_url".to_string()),
    }
}

#[cfg(test)]
fn parse_toml_mcp_config(config: &DiscoveredMcpConfig, raw: &str) -> Vec<McpServerInventory> {
    parse_toml_mcp_config_limited(config, raw, usize::MAX)
}

/// Deliberately narrow, single-line TOML subset. Section paths are structural:
/// environment subtables contribute keys only, never values or server commands.
/// Syntax outside this subset produces an explicit unsupported observation.
fn parse_toml_mcp_config_limited(
    config: &DiscoveredMcpConfig,
    raw: &str,
    server_limit: usize,
) -> Vec<McpServerInventory> {
    let mut servers = BTreeMap::<String, (serde_json::Map<String, Value>, bool)>::new();
    let mut current: Option<(String, bool)> = None;
    let mut active_multiline: Option<&'static str> = None;
    for line in raw.lines() {
        if let Some(delimiter) = active_multiline {
            let count = count_triple_quotes(line, delimiter);
            if count > 0 && count % 2 == 1 {
                active_multiline = None;
            }
            continue;
        }

        let line_clean = strip_toml_comment(line).trim();
        if line_clean.is_empty() {
            continue;
        }

        let count_double = count_triple_quotes(line_clean, "\"\"\"");
        let count_single = count_triple_quotes(line_clean, "'''");
        if count_double > 0 || count_single > 0 {
            let (delimiter, count) = if count_double > 0 {
                ("\"\"\"", count_double)
            } else {
                ("'''", count_single)
            };
            if let Some((name, _)) = &current {
                servers.get_mut(name).unwrap().1 = true;
            }
            if count % 2 == 1 {
                active_multiline = Some(delimiter);
            }
            continue;
        }

        let Some(line) = toml_without_comment(line) else {
            if let Some((name, _)) = &current {
                servers.get_mut(name).unwrap().1 = true;
                continue;
            }
            if line.contains("mcp_servers") || line.contains("mcp.servers") {
                return vec![unsupported_inventory(
                    config,
                    "unknown",
                    "unsupported_toml_mcp_syntax",
                )];
            }
            continue;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            current = None;
            let Some(section) = line
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(toml_key_path)
            else {
                if line.contains("mcp_servers") || line.contains("mcp.servers") {
                    return vec![unsupported_inventory(
                        config,
                        "unknown",
                        "unsupported_toml_mcp_syntax",
                    )];
                }
                continue;
            };
            let tail = if section.first().map(String::as_str) == Some("mcp_servers") {
                &section[1..]
            } else if section.first().map(String::as_str) == Some("mcp")
                && section.get(1).map(String::as_str) == Some("servers")
            {
                &section[2..]
            } else {
                continue;
            };
            let Some(name) = tail.first() else {
                continue;
            };
            let server = servers.entry(name.clone()).or_default();
            let env = tail.len() == 2 && tail[1] == "env";
            if tail.len() == 1 || env {
                current = Some((name.clone(), env));
            } else {
                server.1 = true;
            }
            if servers.len() > server_limit {
                return vec![unsupported_inventory(
                    config,
                    "unknown",
                    "mcp_server_limit_exceeded",
                )];
            }
            continue;
        }
        let Some((name, env)) = &current else {
            continue;
        };
        let (fields, unsupported) = servers.get_mut(name).unwrap();
        // Find the assignment outside a quoted key, not inside its contents.
        let Some((key, value)) = toml_assignment(line) else {
            *unsupported = true;
            continue;
        };
        let Some(keys) = toml_key_path(key) else {
            *unsupported = true;
            continue;
        };
        if keys.len() != 1 {
            *unsupported = true;
            continue;
        }
        let key = &keys[0];
        if *env {
            if toml_string(value).is_none() {
                return vec![unsupported_inventory(
                    config,
                    name,
                    "unsupported_toml_mcp_syntax",
                )];
            }
            fields
                .entry("env")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), Value::Null);
            continue;
        }
        let parsed = match key.as_str() {
            "command" | "url" | "transport" | "type" => toml_string(value).map(Value::String),
            "args" | "tools" => toml_string_array(value)
                .map(|v| Value::Array(v.into_iter().map(Value::String).collect())),
            // Inline tables and multiline values are not represented by this subset.
            "env" => None,
            _ => continue,
        };
        if let Some(parsed) = parsed {
            fields.insert(key.clone(), parsed);
        } else {
            *unsupported = true;
        }
    }
    servers
        .into_iter()
        .map(|(name, (fields, unsupported))| {
            if unsupported {
                unsupported_inventory(config, &name, "unsupported_toml_mcp_syntax")
            } else {
                inventory_from_json_server(config, &name, &fields)
            }
        })
        .collect()
}

fn count_triple_quotes(line: &str, delimiter: &str) -> usize {
    let mut count = 0;
    let mut cursor = line;
    let is_basic = delimiter == "\"\"\"";
    while let Some(pos) = cursor.find(delimiter) {
        if is_basic {
            let backslashes = cursor[..pos]
                .chars()
                .rev()
                .take_while(|&c| c == '\\')
                .count();
            if backslashes % 2 == 1 {
                cursor = &cursor[pos + 1..];
                continue;
            }
        }
        count += 1;
        cursor = &cursor[pos + delimiter.len()..];
    }
    count
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for (index, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_double && ch == '\\' {
            escape = true;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            if ch == '#' {
                return &line[..index];
            }
            if ch == '"' {
                in_double = true;
            } else if ch == '\'' {
                in_single = true;
            }
        }
    }
    line
}

fn toml_without_comment(line: &str) -> Option<&str> {
    let (mut quote, mut escape) = (None, false);
    for (index, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escape = true;
            continue;
        }
        if quote == Some(ch) {
            quote = None;
        } else if quote.is_none() {
            if ch == '#' {
                return Some(&line[..index]);
            }
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
            }
        }
    }
    quote.is_none().then_some(line)
}

fn toml_assignment(line: &str) -> Option<(&str, &str)> {
    let (mut quote, mut escape) = (None, false);
    for (index, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escape = true;
            continue;
        }
        if quote == Some(ch) {
            quote = None;
        } else if quote.is_none() {
            if ch == '=' {
                return Some((line[..index].trim(), line[index + 1..].trim()));
            }
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
            }
        }
    }
    None
}

fn toml_quoted(value: &str) -> Option<(String, &str)> {
    let quote = value.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut escape = false;
    for (index, ch) in value.char_indices().skip(1) {
        if escape {
            escape = false;
            continue;
        }
        if quote == '"' && ch == '\\' {
            escape = true;
            continue;
        }
        if ch == quote {
            let text = if quote == '"' {
                serde_json::from_str(&value[..index + 1]).ok()?
            } else {
                value[1..index].to_string()
            };
            return Some((text, &value[index + 1..]));
        }
    }
    None
}

fn toml_string(value: &str) -> Option<String> {
    let (text, rest) = toml_quoted(value.trim())?;
    rest.trim().is_empty().then_some(text)
}

fn toml_key_path(mut value: &str) -> Option<Vec<String>> {
    let mut keys = Vec::new();
    loop {
        value = value.trim_start();
        let (key, rest) = if value.starts_with(['\'', '"']) {
            toml_quoted(value)?
        } else {
            let end = value
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(value.len());
            if end == 0 {
                return None;
            }
            (value[..end].to_string(), &value[end..])
        };
        keys.push(key);
        let rest = rest.trim_start();
        if rest.is_empty() {
            return Some(keys);
        }
        value = rest.strip_prefix('.')?;
    }
}

fn toml_string_array(value: &str) -> Option<Vec<String>> {
    let mut rest = value.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut values = Vec::new();
    while !rest.is_empty() {
        let (value, tail) = toml_quoted(rest)?;
        values.push(value);
        rest = tail.trim();
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(',')?.trim();
    }
    Some(values)
}

fn unsupported_inventory(
    config: &DiscoveredMcpConfig,
    name: &str,
    reason: &str,
) -> McpServerInventory {
    McpServerInventory {
        client: config.client,
        source_id: config.id.to_string(),
        path: config.path.clone(),
        server_name: name.to_string(),
        transport: None,
        command: None,
        package: None,
        url_host: None,
        arg_count: 0,
        env_keys: Vec::new(),
        declared_tools: Vec::new(),
        supported: false,
        unsupported_reason: Some(reason.to_string()),
    }
}

fn string_value(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    object.get(key).and_then(Value::as_str).map(str::to_string)
}

fn sorted_keys<'a>(keys: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut values = keys.cloned().collect::<Vec<_>>();
    values.sort();
    values
}

fn declared_tools(value: Option<&Value>) -> Vec<String> {
    let mut tools = value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .or_else(|| item.get("name").and_then(Value::as_str).map(str::to_string))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    tools.sort();
    tools.dedup();
    tools
}

fn first_string_array_value(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_array)?
        .iter()
        .find_map(Value::as_str)
        .map(str::to_string)
}

fn package_from_command(command: &str) -> Option<String> {
    command
        .split_whitespace()
        .find(|part| {
            part.starts_with("@")
                || part.starts_with("mcp-")
                || part.contains("/mcp")
                || part.contains("mcp-server")
        })
        .map(str::to_string)
}

fn package_from_arg(arg: &str) -> Option<String> {
    (arg.starts_with('@') || arg.starts_with("mcp-") || arg.contains("mcp-server"))
        .then_some(arg.to_string())
}

fn host_from_url(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    after_scheme
        .split(['/', '?', '#'])
        .next()
        .map(|authority| {
            authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host)
        })
        .filter(|host| !host.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests;
