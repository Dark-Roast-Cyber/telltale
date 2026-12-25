//! Where Telltale keeps its files for this user, resolved as the CLI does.

use std::path::PathBuf;

use telltale_sources::paths::{
    LOG_PATH_ENV, PathDefaults, PathProfile, STATE_PATH_ENV, resolve_log_path, resolve_state_path,
};

#[derive(Clone, Debug)]
pub struct Environment {
    pub log_path: PathBuf,
    pub state_path: PathBuf,
    /// The machine-wide configuration root. Read, never written.
    pub system_config: Option<PathBuf>,
    /// The user's configuration root, where the app writes.
    pub user_config: PathBuf,
}

impl Environment {
    pub fn from_process() -> Self {
        Self::from_lookup(|name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
    }

    pub fn from_lookup(path: impl Fn(&str) -> Option<PathBuf>) -> Self {
        let home = path("HOME").or_else(|| path("USERPROFILE"));
        let mut defaults = PathDefaults::default();
        defaults.home = home.clone();
        defaults.xdg_state_home = path("XDG_STATE_HOME");
        defaults.local_app_data = path("LOCALAPPDATA");
        defaults.app_data = path("APPDATA");
        defaults.program_data = path("ProgramData");
        defaults.log_path = path(LOG_PATH_ENV);
        defaults.state_path = path(STATE_PATH_ENV);
        Self {
            log_path: resolve_log_path(PathProfile::User, None, &defaults),
            state_path: resolve_state_path(PathProfile::User, None, &defaults),
            system_config: if cfg!(windows) {
                path("ProgramData").map(|root| root.join("telltale"))
            } else {
                Some(PathBuf::from("/etc/telltale"))
            },
            user_config: path("XDG_CONFIG_HOME")
                .or_else(|| home.map(|home| home.join(".config")))
                .unwrap_or_default()
                .join("telltale"),
        }
    }
}
