//! Source discovery for scans: project configuration, operational source
//! selection and discovery accounting for health output.

use std::path::{Path, PathBuf};

use telltale_discover::discovery::{
    DiscoveryError, discover_sources_with_projects_for_clients,
    discover_sources_with_projects_for_clients_best_effort,
};
use telltale_schema::clients::ClientId;
use telltale_schema::source::Source;
use telltale_sources::clients::selected_registry;

#[derive(Clone)]
pub(super) struct ProjectConfigurationAccounting {
    pub(super) mode: &'static str,
    pub(super) document_attempt_count: usize,
    pub(super) document_success_count: usize,
    pub(super) document_failure_count: usize,
    pub(super) loaded_project_count: usize,
}

impl ProjectConfigurationAccounting {
    pub(super) fn none() -> Self {
        Self {
            mode: "none",
            document_attempt_count: 0,
            document_success_count: 0,
            document_failure_count: 0,
            loaded_project_count: 0,
        }
    }

    pub(super) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "mode": self.mode,
            "document_attempt_count": self.document_attempt_count,
            "document_success_count": self.document_success_count,
            "document_failure_count": self.document_failure_count,
            "loaded_project_count": self.loaded_project_count,
        })
    }
}

pub(super) fn load_project_configuration(
    root: &Path,
    paths: &[PathBuf],
) -> (
    Vec<crate::projects::ProjectDef>,
    ProjectConfigurationAccounting,
) {
    if paths.is_empty() && root == Path::new(".") {
        let projects =
            crate::projects::load_default_projects(crate::host_environment::user_home().as_deref());
        let loaded_project_count = projects.len();
        return (
            projects,
            ProjectConfigurationAccounting {
                mode: "default_roots",
                document_attempt_count: 0,
                document_success_count: 0,
                document_failure_count: 0,
                loaded_project_count,
            },
        );
    }
    if paths.is_empty() {
        return (Vec::new(), ProjectConfigurationAccounting::none());
    }

    let mut projects = Vec::new();
    let mut document_success_count = 0;
    let mut document_failure_count = 0;
    let home = crate::host_environment::user_home();
    for path in paths {
        match crate::projects::load_project_config(path, home.as_deref()) {
            Ok(loaded) => {
                document_success_count += 1;
                projects.extend(loaded);
            }
            Err(_) => document_failure_count += 1,
        }
    }
    let loaded_project_count = projects.len();
    (
        projects,
        ProjectConfigurationAccounting {
            mode: "configured_documents",
            document_attempt_count: paths.len(),
            document_success_count,
            document_failure_count,
            loaded_project_count,
        },
    )
}

#[derive(Clone)]
pub(super) struct SourceDiscoveryAccounting {
    pub(super) checked_status: &'static str,
    pub(super) first_error_category: Option<&'static str>,
    pub(super) best_effort_fallback_used: bool,
    pub(super) returned_source_count: usize,
    pub(super) operational_source_count: usize,
    pub(super) project_configuration: ProjectConfigurationAccounting,
}

impl SourceDiscoveryAccounting {
    pub(super) fn json(
        &self,
        basis: &'static str,
        performed_for_current_scan: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "basis": basis,
            "performed_for_current_scan": performed_for_current_scan,
            "checked_status": self.checked_status,
            "first_error_category": self.first_error_category,
            "best_effort_fallback_used": self.best_effort_fallback_used,
            "returned_source_count": self.returned_source_count,
            "operational_source_count": self.operational_source_count,
            "project_configuration": self.project_configuration.json(),
        })
    }
}

fn discovery_error_category(error: &DiscoveryError) -> &'static str {
    match error {
        DiscoveryError::InvalidRoot { .. } => "invalid_root",
        DiscoveryError::Traversal { .. } => "traversal",
        _ => "other",
    }
}

struct DiscoveryResolution {
    sources: Vec<Source>,
    checked_status: &'static str,
    first_error_category: Option<&'static str>,
    best_effort_fallback_used: bool,
}

fn resolve_discovery_result(
    checked: Result<Vec<Source>, DiscoveryError>,
    best_effort: impl FnOnce() -> Vec<Source>,
) -> DiscoveryResolution {
    match checked {
        Ok(sources) => DiscoveryResolution {
            sources,
            checked_status: "succeeded",
            first_error_category: None,
            best_effort_fallback_used: false,
        },
        Err(error) => DiscoveryResolution {
            sources: best_effort(),
            checked_status: "first_error",
            first_error_category: Some(discovery_error_category(&error)),
            best_effort_fallback_used: true,
        },
    }
}

pub(super) fn discover_operational_sources(
    root: &crate::discovery::DiscoveryRoot,
    clients: &[ClientId],
    max_sources: Option<usize>,
    project_configs: &[crate::projects::ProjectDef],
    project_configuration: &ProjectConfigurationAccounting,
) -> (Vec<Source>, SourceDiscoveryAccounting) {
    let registry = &selected_registry(clients);
    let resolution = resolve_discovery_result(
        discover_sources_with_projects_for_clients(root, clients, project_configs, registry),
        || {
            discover_sources_with_projects_for_clients_best_effort(
                root,
                clients,
                project_configs,
                registry,
            )
        },
    );
    let DiscoveryResolution {
        mut sources,
        checked_status,
        first_error_category,
        best_effort_fallback_used,
    } = resolution;
    let returned_source_count = sources.len();
    if let Some(max_sources) = max_sources {
        sources.truncate(max_sources);
    }
    let operational_source_count = sources.len();
    (
        sources,
        SourceDiscoveryAccounting {
            checked_status,
            first_error_category,
            best_effort_fallback_used,
            returned_source_count,
            operational_source_count,
            project_configuration: project_configuration.clone(),
        },
    )
}

#[cfg(test)]
mod tests;
