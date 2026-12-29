//! Compatibility entry points using the supported acquisition registry.
//!
//! Filesystem discovery is implemented once in `telltale-discover`. Broad tool
//! inventory is intentionally never passed as a supported-source registry.

use crate::clients::{ClientSourceDef, supported_clients};
use crate::projects::ProjectDef;
use std::path::{Path, PathBuf};
use telltale_discover::discovery as shared;
use telltale_schema::{clients::ClientId, source::Source};

pub use shared::{
    BoundedDiscoveryError, DiscoveryError, DiscoveryRoot, FixtureSign, InvalidStoreOverride,
    ProfileRoots, StoreFileWatch, is_store_file_source,
};

/// Every setting profile discovery of the supported sources can read; see
/// [`ProfileRoots::setting_names`].
pub fn profile_setting_names() -> std::collections::BTreeSet<&'static str> {
    ProfileRoots::setting_names(supported_clients())
}

#[cfg(test)]
mod tests;

/// Discovers every supported source under `root`, a directory or a
/// caller-resolved [`ProfileRoots`]. Fails when the root or a
/// source directory cannot be read.
pub fn discover_sources(root: impl Into<DiscoveryRoot>) -> Result<Vec<Source>, DiscoveryError> {
    shared::discover_sources(root, supported_clients())
}

pub fn discover_sources_bounded(
    root: impl Into<DiscoveryRoot>,
    client: ClientId,
    max_entries: usize,
) -> Result<Vec<Source>, BoundedDiscoveryError> {
    shared::discover_sources_bounded(root, client, max_entries, supported_clients())
}

/// Discovers every supported source under `root`, skipping what cannot be
/// read.
pub fn discover_sources_best_effort(root: impl Into<DiscoveryRoot>) -> Vec<Source> {
    shared::discover_sources_best_effort(root, supported_clients())
}

pub fn discover_sources_with_projects(
    root: impl Into<DiscoveryRoot>,
    projects: &[ProjectDef],
) -> Result<Vec<Source>, DiscoveryError> {
    shared::discover_sources_with_projects(root, projects, supported_clients())
}

pub fn discover_sources_with_projects_best_effort(
    root: impl Into<DiscoveryRoot>,
    projects: &[ProjectDef],
) -> Vec<Source> {
    shared::discover_sources_with_projects_best_effort(root, projects, supported_clients())
}

pub fn discover_watch_roots(root: impl Into<DiscoveryRoot>) -> Vec<PathBuf> {
    shared::discover_watch_roots(root, supported_clients())
}

/// The directories to watch under `root` for `clients`' sources.
pub fn discover_watch_roots_for_clients(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
) -> Vec<PathBuf> {
    shared::discover_watch_roots_for_clients(root, clients, supported_clients())
}

pub fn discover_watch_roots_with_projects(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    projects: &[ProjectDef],
) -> Vec<PathBuf> {
    shared::discover_watch_roots_with_projects(root, clients, projects, supported_clients())
}

pub fn source_search_root(root: impl Into<DiscoveryRoot>, source_def: ClientSourceDef) -> PathBuf {
    shared::source_search_root(root, source_def, supported_clients())
}

/// What makes `root` look like a tree of test data. See the shared function.
pub fn fixture_sign(root: &Path) -> Option<FixtureSign> {
    shared::fixture_sign(root, supported_clients())
}

pub fn is_fixture_root(root: &Path) -> bool {
    shared::is_fixture_root(root, supported_clients())
}

pub fn opencode_data_directories(root: impl Into<DiscoveryRoot>) -> Vec<PathBuf> {
    shared::opencode_data_directories(root, supported_clients())
}

pub fn opencode_database_override(
    root: impl Into<DiscoveryRoot>,
) -> Result<Option<PathBuf>, BoundedDiscoveryError> {
    shared::opencode_database_override(root)
}

/// Store-file watch policy for the selected clients. See the shared function.
pub fn store_file_watch(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
) -> Result<StoreFileWatch, InvalidStoreOverride> {
    shared::store_file_watch(root, clients, supported_clients())
}

/// The selected clients' store-file override. See the shared function.
pub fn store_file_override_for_clients(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
) -> Result<Option<PathBuf>, InvalidStoreOverride> {
    shared::store_file_override_for_clients(root, clients, supported_clients())
}

/// Whether `env` sets a variable only environment-resolved discovery reads
/// for a selected client's sources. See the shared function.
pub fn environment_configures_sources(
    clients: &[ClientId],
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> bool {
    shared::environment_configures_sources(supported_clients(), clients, env)
}
