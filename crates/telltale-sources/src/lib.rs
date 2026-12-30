//! Telltale's source registry, native extraction, canonical acquisition and
//! legacy installed-agent inventory. Discovery delegates to `telltale-discover`.
//!
//! Source modules read local agent session stores into source-native facts and
//! Canonical Observation v2. There is no normalized-record compatibility path.
//! Detection, scoring, and delivery live in the downstream crates.

pub mod acquisition;
pub mod clients;
#[cfg(feature = "zstd")]
pub mod compression;
pub mod discovery;
pub mod install_inventory;
pub mod journal;
pub mod mcp;
pub mod paths;
pub mod projects;
pub mod retired;
pub(crate) mod source_read;
pub mod sources;
pub(crate) mod tool_operation;

/// How Antigravity's hook adapter reads a call as its transcripts are read.
#[doc(hidden)]
pub use sources::antigravity::tools::reached_tool as antigravity_reached_tool;

/// One built-in tool a source's table declares, for tests that check the
/// tables against recorded upstream tool lists and against the name lists
/// detection keeps as its fallback.
#[doc(hidden)]
pub struct DeclaredTool {
    pub client: telltale_schema::clients::ClientId,
    pub name: &'static str,
    pub kind: telltale_schema::observation::ToolKind,
    /// Argument keys the row reads, by category: `command`, `written`, `read`,
    /// `url` and `patch`.
    pub operand_keys: Vec<(&'static str, &'static [&'static str])>,
}

/// The argument keys that hold a command in the built-in tools of `client`.
#[doc(hidden)]
pub fn command_keys(client: telltale_schema::clients::ClientId) -> Vec<&'static str> {
    let rows = tool_operation::table(client).unwrap_or_default().iter();
    rows.flat_map(|spec| spec.command_keys()).copied().collect()
}

/// Every built-in tool each source declares.
#[doc(hidden)]
pub fn declared_tools() -> Vec<DeclaredTool> {
    clients::supported_clients()
        .iter()
        .chain(clients::experimental_clients())
        .flat_map(|def| {
            let client = def.id;
            tool_operation::table(client)
                .unwrap_or_default()
                .iter()
                .map(move |spec| DeclaredTool {
                    client,
                    name: spec.name(),
                    kind: spec.kind(),
                    operand_keys: spec.operand_keys().into_iter().collect(),
                })
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative)
}
