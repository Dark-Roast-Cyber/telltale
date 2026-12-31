//! Opt-in local install and static MCP configuration inventory, re-exported
//! at the crate root.
//!
//! These APIs reuse the existing collectors without compiling rules, connecting
//! to MCP servers, or starting a watcher. Pipeline scans do not call them, and
//! this facade does not change CLI scan/watch activation.
//!
//! Use [`collect_install_inventory_with_context`] with an explicit, host-owned
//! [`InstallInventoryContext`], for example from
//! [`InstallInventoryContext::for_profile`]. Nothing here reads the process
//! environment. Snapshots contain signal presence and path hashes, not raw
//! paths. The context itself contains paths; it is caller configuration, not
//! safe telemetry.

use std::path::{Path, PathBuf};

use crate::{ClientId, Event, RiskThresholds, Source};

pub use telltale_sources::install_inventory::{
    AgentInstallObservation, InstallConfidence, InstallInventoryContext, InstallInventorySnapshot,
    InstallSignal, collect_install_inventory_with_context, collect_install_inventory_with_sources,
    snapshot_to_event,
};

pub use telltale_sources::mcp::{
    McpConfigInput, McpInventoryInput, McpInventoryObservation, McpInventoryState,
    McpServerInventory, collect_mcp_inventory,
};

/// Read supported static MCP configurations under `root`, returned as
/// structured servers for a host that builds its own inventory view. `path` is
/// the local config path, host data like `Source.path`: hash it before it
/// leaves the host. No server connection or command execution occurs.
pub fn discover_mcp_inventory_servers(root: &Path) -> Vec<McpServerInventory> {
    telltale_sources::mcp::acquire_mcp_inventory_with_workspaces(root, &workspace_roots(root))
        .into_iter()
        .filter_map(|config| config.servers.ok())
        .flatten()
        .collect()
}

/// The workspace roots [`discover_mcp_scan`] walks for `root`.
fn workspace_roots(root: &Path) -> Vec<PathBuf> {
    if root.is_dir() {
        vec![root.to_path_buf()]
    } else {
        Vec::new()
    }
}

/// Internal scan composition, not an additional supported embedding interface.
#[doc(hidden)]
#[derive(Default)]
pub struct McpScan {
    pub servers: Vec<McpServerInventory>,
    pub events: Vec<(Source, Event)>,
}

/// One bounded scan-local acquisition supplies inventory and usage inference.
#[doc(hidden)]
pub fn discover_mcp_scan(
    root: &Path,
    risk_thresholds: RiskThresholds,
) -> Result<McpScan, crate::RiskAccountingError> {
    discover_mcp_scan_with_workspaces(root, &workspace_roots(root), &[], risk_thresholds)
}

/// Scan-local acquisition with workspace traversal explicitly scoped by the
/// caller, independently of the root used to locate user configuration files.
/// `clients` adds the files of the experimental clients it names.
#[doc(hidden)]
pub fn discover_mcp_scan_with_workspaces(
    root: &Path,
    workspace_roots: &[PathBuf],
    clients: &[ClientId],
    risk_thresholds: RiskThresholds,
) -> Result<McpScan, crate::RiskAccountingError> {
    use telltale_detect::mcp::{project_mcp_inventory, project_mcp_inventory_error};

    let mut scan = McpScan::default();
    for config in
        telltale_sources::mcp::acquire_mcp_inventory_for_clients(root, workspace_roots, clients)
    {
        match config.servers {
            Ok(servers) => {
                for server in &servers {
                    scan.events.push((
                        config.source.clone(),
                        project_mcp_inventory(server, risk_thresholds)?,
                    ));
                }
                scan.servers.extend(servers);
            }
            Err(reason) => {
                let event =
                    project_mcp_inventory_error(config.source.client, reason, risk_thresholds)?;
                scan.events.push((config.source, event));
            }
        }
    }
    Ok(scan)
}

#[cfg(test)]
mod tests;
