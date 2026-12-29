//! Discovery of local configuration files (system, user and explicit roots) and
//! resolution of rule, policy and allowlist paths. Setting values and their
//! precedence live in `settings`.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::rules::{CommunityRules, RuleInputs, RulePackPaths};

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
const SYSTEM_CONFIG_ROOT: &str = "/etc/telltale";

pub(crate) const SETTINGS_FOLDER: &str = "settings.d";
const ALLOWLISTS_FOLDER: &str = "allowlists.d";
const OUTPUTS_FOLDER: &str = "outputs.d";

/// The rule folders of a config root: organization, deployment and local
/// rules, rule packages, overrides and policies.
pub(crate) const RULE_FOLDERS: [&str; 6] = [
    "organization-rules.d",
    "rules.d",
    "ui-rules.d",
    "rule-packages.d",
    "overrides.d",
    "policies.d",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalConfigFiles {
    pub organization_rule_paths: Vec<PathBuf>,
    pub deployment_rule_paths: Vec<PathBuf>,
    pub local_rule_paths: Vec<PathBuf>,
    pub rule_paths: Vec<PathBuf>,
    pub rule_package_paths: Vec<PathBuf>,
    pub override_paths: Vec<PathBuf>,
    pub policy_paths: Vec<PathBuf>,
    pub allowlist_paths: Vec<PathBuf>,
    pub output_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalConfigDiscoveryKind {
    Rules,
    Scan,
}

pub(crate) fn discover_local_config_files(
    explicit_roots: &[PathBuf],
    no_local_config: bool,
    kind: LocalConfigDiscoveryKind,
) -> Result<LocalConfigFiles, Box<dyn std::error::Error>> {
    if no_local_config {
        return Ok(LocalConfigFiles::default());
    }

    let roots = active_config_roots(explicit_roots)?;
    let (allowlist_paths, output_paths) = if matches!(kind, LocalConfigDiscoveryKind::Scan) {
        (
            discover_yaml_files(&roots, ALLOWLISTS_FOLDER)?,
            discover_yaml_files(&roots, OUTPUTS_FOLDER)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let [
        organization,
        deployment,
        local,
        packages,
        overrides,
        policies,
    ] = RULE_FOLDERS;
    let organization_rule_paths = discover_yaml_files(&roots, organization)?;
    let deployment_rule_paths = discover_yaml_files(&roots, deployment)?;
    let local_rule_paths = discover_yaml_files(&roots, local)?;
    let rule_paths = organization_rule_paths
        .iter()
        .chain(deployment_rule_paths.iter())
        .chain(local_rule_paths.iter())
        .cloned()
        .collect();
    Ok(LocalConfigFiles {
        organization_rule_paths,
        deployment_rule_paths,
        local_rule_paths,
        rule_paths,
        rule_package_paths: discover_yaml_files(&roots, packages)?,
        override_paths: discover_yaml_files(&roots, overrides)?,
        policy_paths: discover_yaml_files(&roots, policies)?,
        allowlist_paths,
        output_paths,
    })
}

impl LocalConfigFiles {
    /// The rule inputs these files supply, with no `--rules` files and the
    /// bundled defaults loaded. A `--policy` replaces the discovered policy
    /// files; without one, more than one discovered is an error.
    pub(crate) fn rule_inputs(
        &self,
        community: CommunityRules,
        policy: Option<&Path>,
    ) -> Result<RuleInputs, Box<dyn std::error::Error>> {
        Ok(RuleInputs {
            packs: RulePackPaths {
                organization: self.organization_rule_paths.clone(),
                deployment: self.deployment_rule_paths.clone(),
                local: self.local_rule_paths.clone(),
                packages: self.rule_package_paths.clone(),
                community,
            },
            overrides: self.override_paths.clone(),
            policy: resolve_policy_path(policy, &self.policy_paths)?,
            ..RuleInputs::default()
        })
    }
}

/// The name of a configuration file for an error message. The binary bounds
/// diagnostics and redacts full paths there, so a file appears by its last part,
/// after the folder if that is one of a config root: files in several folders often
/// have one name. It is escaped, because a writable config root can choose any name,
/// and it must not carry terminal control or bidirectional text.
pub(crate) fn shown_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.escape_default();
    let parent = path.parent().and_then(Path::file_name);
    let folder = [SETTINGS_FOLDER, ALLOWLISTS_FOLDER, OUTPUTS_FOLDER]
        .into_iter()
        .chain(RULE_FOLDERS)
        .find(|folder| parent.is_some_and(|parent| parent == *folder));
    match folder {
        Some(folder) => format!("{folder}{}{name}", std::path::MAIN_SEPARATOR),
        None => name.to_string(),
    }
}

/// `error` with each of `files` that it names by its path under its
/// [`shown_name`] instead.
fn name_files<'a>(
    error: Box<dyn std::error::Error>,
    files: impl IntoIterator<Item = &'a PathBuf>,
) -> Box<dyn std::error::Error> {
    let mut names = files
        .into_iter()
        .flat_map(|path| {
            let canonical = telltale_core::rule_resolution::source_label_path(path);
            // The source name of a rule file goes on after the path.
            let source = format!("{canonical}#document:0");
            [path.display().to_string(), canonical, source].map(|text| (text, shown_name(path)))
        })
        .filter(|(text, name)| text != name)
        .collect::<Vec<_>>();
    // One path can begin another.
    names.sort_by_key(|(text, _)| std::cmp::Reverse(text.len()));
    let message = error.to_string();
    let named = names.iter().fold(message.clone(), |message, (text, name)| {
        message.replace(text, name)
    });
    if named == message {
        error
    } else {
        named.into()
    }
}

/// An error of [`RuleInputs::resolve`] with file names.
pub(crate) fn name_rule_files(
    error: Box<dyn std::error::Error>,
    rules: &RuleInputs,
) -> Box<dyn std::error::Error> {
    let packs = &rules.packs;
    name_files(
        error,
        [
            &packs.organization,
            &packs.deployment,
            &packs.local,
            &packs.packages,
            &rules.explicit,
            &rules.overrides,
        ]
        .into_iter()
        .flatten()
        .chain(&rules.policy),
    )
}

pub(crate) fn load_allowlist(
    path: Option<&Path>,
) -> Result<crate::allowlist::Allowlist, Box<dyn std::error::Error>> {
    crate::allowlist::load_allowlist(path)
        .map_err(|error| name_files(error, &path.map(Path::to_path_buf)))
}

/// The `allowlists.d` files, for a command that reads no allowlist and only tells
/// of them. None if they cannot be listed.
pub(crate) fn discover_allowlists(
    explicit_roots: &[PathBuf],
    no_local_config: bool,
) -> Vec<PathBuf> {
    if no_local_config {
        return Vec::new();
    }
    active_config_roots(explicit_roots)
        .and_then(|roots| discover_yaml_files(&roots, ALLOWLISTS_FOLDER))
        .unwrap_or_default()
}

pub(crate) fn load_outputs(
    paths: &[PathBuf],
) -> Result<crate::sink::config::LoadedOutputsConfig, Box<dyn std::error::Error>> {
    crate::sink::config::load_outputs_config_with_delivery(paths)
        .map_err(|error| name_files(error, paths))
}

/// `settings.d/*.yaml` files in root order, sorted within each root.
pub(crate) fn discover_settings_files(
    explicit_roots: &[PathBuf],
    no_local_config: bool,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    if no_local_config {
        return Ok(Vec::new());
    }
    discover_yaml_files(&active_config_roots(explicit_roots)?, SETTINGS_FOLDER)
}

pub(crate) fn effective_rule_paths(discovered: &[PathBuf], explicit: &[PathBuf]) -> Vec<PathBuf> {
    discovered.iter().chain(explicit.iter()).cloned().collect()
}

pub(crate) fn resolve_policy_path(
    explicit: Option<&Path>,
    discovered: &[PathBuf],
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    resolve_single_discovered_path(explicit, discovered, "policy", "--policy")
}

pub(crate) fn resolve_allowlist_path(
    explicit: Option<&Path>,
    discovered: &[PathBuf],
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    resolve_single_discovered_path(explicit, discovered, "allowlist", "--allowlist")
}

fn active_config_roots(
    explicit_roots: &[PathBuf],
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let optional = explicit_roots.is_empty();
    let candidates = if optional {
        default_config_roots()
    } else {
        explicit_roots.to_vec()
    };
    #[cfg(windows)]
    if optional {
        refuse_legacy_system_root()?;
    }
    let mut roots = Vec::new();
    for root in candidates {
        // A pinned user root was there when the hook command was generated.
        let pinned = pinned_user_config_root() == Some(root.as_path());
        let metadata = config_metadata(&root, optional && !pinned).map_err(|error| {
            if pinned {
                format!("the pinned user config root (--user-config-dir) is unavailable: {error}; restore it or generate the hook settings again")
                    .into()
            } else {
                Box::<dyn std::error::Error>::from(error)
            }
        })?;
        let Some(metadata) = metadata else {
            continue;
        };
        if !metadata.is_dir() {
            return Err("local config root is not a directory".into());
        }
        trust_system_path(&root, &root)?;
        roots.push(root);
    }
    Ok(roots)
}

/// Before 0.8 the Windows system root was the literal `\etc\telltale` on the
/// current drive, which any user can create. Refuse it rather than silently
/// stop reading an operator's configuration.
#[cfg(windows)]
fn refuse_legacy_system_root() -> Result<(), Box<dyn std::error::Error>> {
    let legacy = Path::new(r"\etc\telltale");
    match fs::symlink_metadata(legacy) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ if system_config_root().is_some_and(|root| same_directory(legacy, &root)) => Ok(()),
        _ => Err(concat!(
            r"\etc\telltale is no longer a config root; move it to %ProgramData%\telltale",
            " (writable only by Administrators, SYSTEM and TrustedInstaller) or remove it"
        )
        .into()),
    }
}

/// The system config root: `/etc/telltale`, or on Windows `telltale` in the
/// `ProgramData` known folder (`None` only if Windows cannot resolve it).
pub(crate) fn system_config_root() -> Option<PathBuf> {
    #[cfg(windows)]
    return windows::program_data().map(|root| root.join("telltale"));
    #[cfg(not(windows))]
    Some(PathBuf::from(SYSTEM_CONFIG_ROOT))
}

#[cfg(all(feature = "hooks", windows))]
pub(crate) fn program_data() -> Option<PathBuf> {
    windows::program_data()
}

#[cfg(all(feature = "hooks", windows))]
pub(crate) fn program_files() -> Option<PathBuf> {
    windows::program_files()
}

#[cfg(windows)]
fn same_directory(a: &Path, b: &Path) -> bool {
    a == b || matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// On Windows, `path` read from the system root (however it is named) must be
/// owned by and writable only by Administrators, SYSTEM or TrustedInstaller,
/// and not be a link; anything else fails the load. `/etc` gives a Unix root
/// that guarantee by default, so Unix is not checked.
fn trust_system_path(root: &Path, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    if system_config_root().is_some_and(|system| same_directory(root, &system)) {
        return match windows::administrator_only(path) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(untrusted)) => Err(format!(
                "system config path {} {untrusted}; only Administrators, SYSTEM and TrustedInstaller may own or change the system config root",
                path.display()
            )
            .into()),
            Err(error) => Err(format!(
                "system config path {} could not be checked: {:?}",
                path.display(),
                error.kind()
            )
            .into()),
        };
    }
    let _ = (root, path);
    Ok(())
}

fn config_metadata(path: &Path, optional: bool) -> io::Result<Option<fs::Metadata>> {
    config_metadata_result(path, optional, fs::metadata(path))
}

fn config_metadata_result(
    path: &Path,
    optional: bool,
    result: io::Result<fs::Metadata>,
) -> io::Result<Option<fs::Metadata>> {
    let result = match result {
        Err(error) if optional && error.kind() == io::ErrorKind::NotFound => {
            // Following a dangling symlink is not the same as absent optional config.
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
                Ok(_) => Err(error),
            }
        }
        result => result.map(Some),
    };
    result.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("local config metadata failed: {:?}", error.kind()),
        )
    })
}

/// The settings folder of `root`, or `None` where discovery takes it for absent:
/// not when a root that was named, or pinned, is gone, or behind a dangling link.
#[cfg(feature = "hooks")]
pub(crate) fn settings_folder(root: &Path, explicit: bool) -> io::Result<Option<PathBuf>> {
    let required = explicit || pinned_user_config_root() == Some(root);
    if config_metadata(root, !required)?.is_none() {
        return Ok(None);
    }
    let folder = root.join(SETTINGS_FOLDER);
    Ok(config_metadata(&folder, true)?.map(|_| folder))
}

/// The config roots a command reads: the explicit roots when any are given,
/// else the default roots, whether or not they exist yet.
#[cfg(feature = "hooks")]
pub(crate) fn config_roots(explicit_roots: &[PathBuf]) -> Vec<PathBuf> {
    if explicit_roots.is_empty() {
        default_config_roots()
    } else {
        explicit_roots.to_vec()
    }
}

fn default_config_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = system_config_root().into_iter().collect();
    if let Some(user_root) = pinned_user_config_root()
        .map(Path::to_path_buf)
        .or_else(user_config_root)
    {
        roots.push(user_root);
    }
    roots
}

/// The user config root `telltale hooks … --user-config-dir` pinned for this
/// process. It stands in for the one the environment names, in the same place
/// after the system root, and must exist: the hook command that carries it was
/// generated while it did.
static PINNED_USER_CONFIG_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Pin the user config root for the rest of this process (first pin wins).
#[cfg(feature = "hooks")]
pub(crate) fn pin_user_config_root(root: PathBuf) {
    let _ = PINNED_USER_CONFIG_ROOT.set(root);
}

pub(crate) fn pinned_user_config_root() -> Option<&'static Path> {
    PINNED_USER_CONFIG_ROOT.get().map(PathBuf::as_path)
}

/// The user config root the environment names (`XDG_CONFIG_HOME`, else
/// `HOME` or on Windows `USERPROFILE`), ignoring any pin.
pub(crate) fn user_config_root() -> Option<PathBuf> {
    // Windows rarely sets HOME; USERPROFILE is where Git Bash and similar shells point it.
    let profile = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
    } else {
        None
    };
    user_config_root_from(
        crate::host_environment::xdg_directory("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
        profile,
    )
}

/// [`user_config_root`], with the environment variable that named it.
#[cfg(feature = "hooks")]
pub(crate) fn user_config_root_source() -> Option<(&'static str, PathBuf)> {
    let root = user_config_root()?;
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let name = if crate::host_environment::xdg_directory("XDG_CONFIG_HOME").is_some() {
        "XDG_CONFIG_HOME"
    } else if set("HOME") {
        "HOME"
    } else {
        "USERPROFILE"
    };
    Some((name, root))
}

fn user_config_root_from(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
    windows_profile: Option<OsString>,
) -> Option<PathBuf> {
    let set = |value: Option<OsString>| value.filter(|value| !value.is_empty());
    set(xdg_config_home)
        .map(|value| PathBuf::from(value).join("telltale"))
        .or_else(|| {
            set(home)
                .or_else(|| set(windows_profile))
                .map(|value| PathBuf::from(value).join(".config").join("telltale"))
        })
}

fn discover_yaml_files(
    roots: &[PathBuf],
    subdir: &str,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut discovered = Vec::new();
    for root in roots {
        let dir = root.join(subdir);
        let Some(metadata) = config_metadata(&dir, true)? else {
            continue;
        };
        if !metadata.is_dir() {
            return Err(format!("local config folder {subdir} is not a directory").into());
        }
        let mut files = fs::read_dir(&dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        files.retain(|path| is_yaml_file(path));
        files.sort();
        trust_system_path(root, &dir)?;
        for path in &files {
            let metadata = config_metadata(path, false)
                .map_err(|error| format!("{error} for an entry of {subdir}"))?;
            if !metadata.is_some_and(|metadata| metadata.is_file()) {
                return Err(format!(
                    "local config entry {} is not a regular file",
                    shown_name(path)
                )
                .into());
            }
            trust_system_path(root, path)?;
        }
        discovered.extend(files);
    }
    Ok(discovered)
}

fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("yaml") | Some("yml")
    )
}

fn resolve_single_discovered_path(
    explicit: Option<&Path>,
    discovered: &[PathBuf],
    kind: &str,
    flag: &str,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    if let Some(path) = explicit {
        return Ok(Some(path.to_path_buf()));
    }
    match discovered {
        [] => Ok(None),
        [path] => Ok(Some(path.clone())),
        paths => Err(format!(
            "multiple local {kind} files discovered: {}; pass {flag} explicitly or remove extra {kind} files",
            paths
                .iter()
                .map(|path| shown_name(path))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into()),
    }
}

#[cfg(test)]
mod tests;
