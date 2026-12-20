//! The standalone CLI's view of its process environment.
//!
//! The library crates read no environment variable. Every value they need
//! from the environment (the user profile, platform data directories,
//! session-store relocations and overrides, path overrides, `PATH`, project
//! configuration) is resolved here and passed explicitly.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use telltale_sources::discovery::{DiscoveryRoot, ProfileRoots, profile_setting_names};
use telltale_sources::install_inventory::InstallInventoryContext;
use telltale_sources::paths::{LOG_PATH_ENV, PathDefaults, STATE_PATH_ENV};

/// The project configuration path list variable.
pub(crate) const PROJECT_CONFIG_ENV: &str = "TELLTALE_PROJECT_CONFIG";

fn non_empty(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

fn path(name: &str) -> Option<PathBuf> {
    non_empty(name).map(PathBuf::from)
}

/// The user profile directory: `HOME`, else `USERPROFILE`.
pub(crate) fn user_home() -> Option<PathBuf> {
    path("HOME").or_else(|| path("USERPROFILE"))
}

/// Inputs of the default log and state paths, including the
/// `TELLTALE_LOG_PATH` and `TELLTALE_STATE_PATH` overrides.
pub(crate) fn path_defaults() -> PathDefaults {
    let mut defaults = PathDefaults::default();
    defaults.home = user_home();
    defaults.xdg_state_home = path("XDG_STATE_HOME");
    defaults.local_app_data = path("LOCALAPPDATA");
    defaults.app_data = path("APPDATA");
    defaults.program_data = path("ProgramData");
    defaults.log_path = path(LOG_PATH_ENV);
    defaults.state_path = path(STATE_PATH_ENV);
    defaults
}

/// The user's profile for session-store discovery: the home directory (the
/// current directory without one) and every relocation and override the
/// supported sources declare, as set in this environment.
pub(crate) fn discovery_profile() -> ProfileRoots {
    profile_setting_names().into_iter().fold(
        ProfileRoots::new(user_home().unwrap_or_else(|| PathBuf::from("."))),
        |profile, name| match std::env::var_os(name) {
            Some(value) => profile.with_setting(name, value),
            None => profile,
        },
    )
}

/// What `--root` selects: the default `.` is the user's profile, unless the
/// current directory holds the synthetic fixture layout; any other value is
/// that directory.
pub(crate) fn discovery_root(root: &Path) -> DiscoveryRoot {
    if root == Path::new(".") && !telltale_sources::discovery::is_fixture_root(root) {
        DiscoveryRoot::Profile(discovery_profile())
    } else {
        DiscoveryRoot::Directory(root.to_path_buf())
    }
}

/// Install inventory roots for this user: the profile, `PATH` and
/// `VSCODE_EXTENSIONS`.
pub(crate) fn install_inventory_context() -> InstallInventoryContext {
    InstallInventoryContext::for_profile(
        user_home().unwrap_or_else(|| PathBuf::from(".")),
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("VSCODE_EXTENSIONS").map(PathBuf::from),
    )
}

/// Project configuration files named by `TELLTALE_PROJECT_CONFIG`.
pub(crate) fn project_config_paths() -> Vec<PathBuf> {
    telltale_sources::projects::split_project_config_paths(
        std::env::var_os(PROJECT_CONFIG_ENV).as_deref(),
    )
}

/// The environment values the hooks runtime consults, captured from this
/// process.
#[cfg(feature = "hooks")]
pub(crate) fn hooks_environment() -> telltale_core::hooks::config::HooksEnvironment {
    telltale_core::hooks::config::HooksEnvironment::from_lookup(|name| std::env::var_os(name))
        .with_temp_dir(std::env::temp_dir())
}
