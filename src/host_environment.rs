//! The standalone CLI's view of its process environment.
//!
//! The library crates read no environment variable. Every value they need
//! from the environment (the user profile, platform data directories,
//! session-store relocations and overrides, path overrides, `PATH`, project
//! configuration) is resolved here and passed explicitly.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use telltale_sources::discovery::{DiscoveryRoot, ProfileRoots, profile_setting_names};
use telltale_sources::install_inventory::InstallInventoryContext;
use telltale_sources::paths::{LOG_PATH_ENV, PathDefaults, STATE_PATH_ENV};

/// The project configuration path list variable.
pub(crate) const PROJECT_CONFIG_ENV: &str = "TELLTALE_PROJECT_CONFIG";

fn non_empty(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty() && !is_ignored(name, value))
}

/// Whether `value` is a relative XDG base directory, which the specification has
/// ignored: it would make the current directory, such as a cloned repository, the
/// user's configuration, state or session store. Says so once for each variable.
fn is_ignored(name: &str, value: &OsStr) -> bool {
    static TOLD: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let path = Path::new(value);
    if !name.starts_with("XDG_") || value.is_empty() || path.is_absolute() {
        return false;
    }
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    if told.insert(name.to_owned()) {
        // A closed stderr must not end a hook, as `eprintln!` would.
        let _ = writeln!(
            std::io::stderr(),
            "telltale: {name} is not an absolute path and is ignored"
        );
    }
    true
}

/// The directory an XDG base directory variable names, if it is set to one.
pub(crate) fn xdg_directory(name: &str) -> Option<OsString> {
    debug_assert!(name.starts_with("XDG_"));
    non_empty(name)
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
        |profile, name| match std::env::var_os(name).filter(|value| !is_ignored(name, value)) {
            Some(value) => profile.with_setting(name, value),
            None => profile,
        },
    )
}

/// What `--root` selects: the default `.` is the user's profile, whatever the
/// current directory holds; any other value is that directory.
pub(crate) fn discovery_root(root: &Path) -> DiscoveryRoot {
    if root == Path::new(".") {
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
    telltale_core::hooks::config::HooksEnvironment::from_lookup(|name| {
        std::env::var_os(name).filter(|value| !is_ignored(name, value))
    })
    .with_temp_dir(std::env::temp_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows a path without a drive depends on the current one.
    #[test]
    fn only_an_absolute_xdg_directory_counts() {
        let absolute = std::env::temp_dir();
        assert!(absolute.is_absolute());
        assert!(!is_ignored("XDG_TEST", absolute.as_os_str()));
        for relative in ["folder", r"\folder", "C:folder"] {
            assert!(is_ignored("XDG_TEST", OsStr::new(relative)), "{relative}");
        }
    }
}
