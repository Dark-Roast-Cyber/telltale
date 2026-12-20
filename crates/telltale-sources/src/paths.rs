//! Default JSONL log and scanner state paths per path profile and platform.
//! Embedding hosts and the local event feed reuse this resolver instead of
//! copying defaults. The library reads no environment: the caller supplies
//! [`PathDefaults`]; the CLI fills them from its environment, including the
//! `TELLTALE_LOG_PATH` and `TELLTALE_STATE_PATH` overrides.

use std::path::PathBuf;

/// The CLI's log path override variable.
pub const LOG_PATH_ENV: &str = "TELLTALE_LOG_PATH";
/// The CLI's state path override variable.
pub const STATE_PATH_ENV: &str = "TELLTALE_STATE_PATH";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathProfile {
    User,
    System,
    Project,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostPlatform {
    Linux,
    MacOs,
    Windows,
}

/// Caller-resolved directories the default paths derive from. An unset
/// directory falls back to the platform layout under `home`, and an unset
/// home to the current directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathDefaults {
    /// The user profile directory.
    pub home: Option<PathBuf>,
    /// Linux user state directory (`XDG_STATE_HOME`).
    pub xdg_state_home: Option<PathBuf>,
    /// Windows local application data (`LOCALAPPDATA`).
    pub local_app_data: Option<PathBuf>,
    /// Windows roaming application data (`APPDATA`), used without local data.
    pub app_data: Option<PathBuf>,
    /// Windows machine data (`ProgramData`) for the system profile.
    pub program_data: Option<PathBuf>,
    /// A log path that replaces every profile default.
    pub log_path: Option<PathBuf>,
    /// A state path that replaces every profile default.
    pub state_path: Option<PathBuf>,
}

/// The JSONL log path: `explicit`, else the defaults' override, else the
/// profile's platform default.
pub fn resolve_log_path(
    profile: PathProfile,
    explicit: Option<PathBuf>,
    defaults: &PathDefaults,
) -> PathBuf {
    resolve_log_path_with_env(profile, explicit, current_host_platform(), defaults)
}

/// The scanner state path, resolved as [`resolve_log_path`] is.
pub fn resolve_state_path(
    profile: PathProfile,
    explicit: Option<PathBuf>,
    defaults: &PathDefaults,
) -> PathBuf {
    resolve_state_path_with_env(profile, explicit, current_host_platform(), defaults)
}

fn resolve_log_path_with_env(
    profile: PathProfile,
    explicit: Option<PathBuf>,
    platform: HostPlatform,
    env: &PathDefaults,
) -> PathBuf {
    explicit
        .or_else(|| env.log_path.clone())
        .unwrap_or_else(|| default_log_path(profile, platform, env))
}

fn resolve_state_path_with_env(
    profile: PathProfile,
    explicit: Option<PathBuf>,
    platform: HostPlatform,
    env: &PathDefaults,
) -> PathBuf {
    explicit
        .or_else(|| env.state_path.clone())
        .unwrap_or_else(|| default_state_path(profile, platform, env))
}

fn default_log_path(
    profile: PathProfile,
    platform: HostPlatform,
    env: &PathDefaults,
) -> PathBuf {
    match profile {
        PathProfile::Project => PathBuf::from("logs/telltale-events.jsonl"),
        PathProfile::System => match platform {
            HostPlatform::Linux => PathBuf::from("/var/log/telltale/telltale-events.jsonl"),
            HostPlatform::MacOs => PathBuf::from("/Library/Logs/Telltale/telltale-events.jsonl"),
            HostPlatform::Windows => program_data(env).join("Telltale/Logs/telltale-events.jsonl"),
        },
        PathProfile::User => match platform {
            HostPlatform::Linux => {
                linux_user_state_root(env).join("telltale/logs/telltale-events.jsonl")
            }
            HostPlatform::MacOs => home(env).join("Library/Logs/Telltale/telltale-events.jsonl"),
            HostPlatform::Windows => {
                windows_user_data_root(env).join("Telltale/Logs/telltale-events.jsonl")
            }
        },
    }
}

fn default_state_path(
    profile: PathProfile,
    platform: HostPlatform,
    env: &PathDefaults,
) -> PathBuf {
    match profile {
        PathProfile::Project => PathBuf::from("state/telltale-state.json"),
        PathProfile::System => match platform {
            HostPlatform::Linux => PathBuf::from("/var/lib/telltale/telltale-state.json"),
            HostPlatform::MacOs => {
                PathBuf::from("/Library/Application Support/Telltale/telltale-state.json")
            }
            HostPlatform::Windows => program_data(env).join("Telltale/State/telltale-state.json"),
        },
        PathProfile::User => match platform {
            HostPlatform::Linux => linux_user_state_root(env).join("telltale/telltale-state.json"),
            HostPlatform::MacOs => {
                home(env).join("Library/Application Support/Telltale/telltale-state.json")
            }
            HostPlatform::Windows => {
                windows_user_data_root(env).join("Telltale/State/telltale-state.json")
            }
        },
    }
}

fn linux_user_state_root(env: &PathDefaults) -> PathBuf {
    env.xdg_state_home
        .clone()
        .unwrap_or_else(|| home(env).join(".local/state"))
}

fn windows_user_data_root(env: &PathDefaults) -> PathBuf {
    env.local_app_data
        .clone()
        .or_else(|| env.app_data.clone())
        .unwrap_or_else(|| home(env).join("AppData/Local"))
}

fn program_data(env: &PathDefaults) -> PathBuf {
    env.program_data
        .clone()
        .unwrap_or_else(|| PathBuf::from("C:/ProgramData"))
}

fn home(env: &PathDefaults) -> PathBuf {
    env.home.clone().unwrap_or_else(|| PathBuf::from("."))
}

fn current_host_platform() -> HostPlatform {
    if cfg!(target_os = "windows") {
        HostPlatform::Windows
    } else if cfg!(target_os = "macos") {
        HostPlatform::MacOs
    } else {
        HostPlatform::Linux
    }
}

#[cfg(test)]
mod tests;
