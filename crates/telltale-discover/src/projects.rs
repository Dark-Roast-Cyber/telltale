//! Project configuration: the project roots searched for project-local
//! session-store discovery. No session contents are opened.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use telltale_schema::yaml_limits::{MAX_CONFIG_FILE_BYTES, check_yaml, read_yaml_file};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
pub struct ProjectDef {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
struct ProjectConfig {
    projects: Vec<ProjectDef>,
}

/// Load one project configuration file. `~/` in a project path expands to
/// `home`; without a home it stays literal. The caller resolves the home
/// directory; this reads no environment.
pub fn load_project_config(
    path: &Path,
    home: Option<&Path>,
) -> Result<Vec<ProjectDef>, Box<dyn std::error::Error>> {
    let contents = read_yaml_file(path)?;
    check_yaml(&contents, MAX_CONFIG_FILE_BYTES)?;
    let config: ProjectConfig = serde_yaml::from_str(&contents)?;
    let mut projects = Vec::new();
    for mut project in config.projects {
        let expanded = expand_tilde_with_home(&project.path, home);
        if !expanded.exists() {
            return Err(format!("project path does not exist: {}", expanded.display()).into());
        }
        if !expanded.is_dir() {
            return Err(format!("project path is not a directory: {}", expanded.display()).into());
        }
        project.path = expanded.canonicalize().unwrap_or(expanded);
        projects.push(project);
    }
    Ok(projects)
}

/// Projects from several configuration files, loaded best effort.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectConfigs {
    /// Projects of every file that loaded, in file order.
    pub projects: Vec<ProjectDef>,
    /// Files that failed to load and contributed nothing. Nothing is printed;
    /// the count is the caller's diagnostic.
    pub failed_documents: usize,
}

/// Load each file with [`load_project_config`], skipping and counting failures.
pub fn load_project_configs(paths: &[PathBuf], home: Option<&Path>) -> ProjectConfigs {
    let mut loaded = ProjectConfigs::default();
    for path in paths {
        match load_project_config(path, home) {
            Ok(projects) => loaded.projects.extend(projects),
            Err(_) => loaded.failed_documents += 1,
        }
    }
    loaded
}

/// Split a platform-native path list, such as the value of the CLI's
/// `TELLTALE_PROJECT_CONFIG`, into configuration paths. An empty or absent
/// value names none.
pub fn split_project_config_paths(value: Option<&OsStr>) -> Vec<PathBuf> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| std::env::split_paths(value).collect())
        .unwrap_or_default()
}

/// Returns default project paths to scan when no config is provided.
/// These are common developer workspace directories.
pub fn default_project_paths() -> Vec<PathBuf> {
    vec![PathBuf::from("~/github"), PathBuf::from("~/projects")]
}

/// The default project paths below `home` that exist. Without a home,
/// `~/` stays literal, so none normally exists.
pub fn load_default_projects(home: Option<&Path>) -> Vec<ProjectDef> {
    default_project_paths()
        .into_iter()
        .filter_map(|path| {
            let expanded = expand_tilde_with_home(&path, home);
            if expanded.exists() && expanded.is_dir() {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("default")
                    .to_string();
                Some(ProjectDef {
                    name,
                    path: expanded.canonicalize().unwrap_or(expanded),
                })
            } else {
                None
            }
        })
        .collect()
}

fn expand_tilde_with_home(path: &Path, home: Option<&Path>) -> PathBuf {
    if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix("~/"))
        && let Some(home) = home
    {
        return home.join(rest);
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests;
