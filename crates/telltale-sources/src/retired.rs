//! Harness storage formats Telltale recognizes but no longer reads.
//!
//! A retired format is not a source identity: it has no reader, no
//! registration and no session semantics. Each owning adapter declares its
//! format as one constant and recognizes it from metadata alone (a SQLite
//! schema name check, or a file name under an approved root); nothing else is
//! read. Callers report a recognized format as a coverage limitation, never as
//! a failed or a clean scanned source.

use std::path::PathBuf;

use crate::projects::ProjectDef;
use telltale_schema::clients::ClientId;

/// One retired harness storage format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetiredSourceFormat {
    /// The harness that wrote it.
    pub client: ClientId,
    /// Stable, closed code, such as `opencode_message_part`.
    pub code: &'static str,
    /// Plain operator text that follows the client's display name. Content
    /// free and fixed; it never names a path.
    pub summary: &'static str,
}

/// Every retired format, in a stable order.
pub const RETIRED_SOURCE_FORMATS: &[RetiredSourceFormat] = &[
    crate::sources::opencode::RETIRED_MESSAGE_PART,
    crate::sources::copilot::RETIRED_PROCESS_LOG,
];

/// A retired format recognized as files with `extension` directly in
/// `project_relative_path` below an approved project root.
pub(crate) struct ProjectArtifact {
    pub(crate) format: &'static RetiredSourceFormat,
    pub(crate) project_relative_path: &'static str,
    pub(crate) extension: &'static str,
}

const PROJECT_ARTIFACTS: &[ProjectArtifact] = &[crate::sources::copilot::RETIRED_PROCESS_LOG_FILES];

/// Files of one retired format below the approved project roots.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetiredProjectArtifacts {
    pub format: &'static RetiredSourceFormat,
    /// Sorted; at most [`MAX_PROJECT_ARTIFACTS`].
    pub paths: Vec<PathBuf>,
    /// The search stopped at its bound, so `paths` is a lower bound.
    pub truncated: bool,
    /// Part of the search path could not be read, so files may be missing.
    pub incomplete: bool,
}

/// Files of one retired format a scan examines at most.
pub const MAX_PROJECT_ARTIFACTS: usize = 64;

/// Retired-format files below the caller's approved project roots, one entry
/// per format of the selected clients (all when empty). Found by name through
/// the bounded project-local search; no file is opened.
pub fn discover_retired_project_artifacts(
    projects: &[ProjectDef],
    clients: &[ClientId],
) -> Vec<RetiredProjectArtifacts> {
    PROJECT_ARTIFACTS
        .iter()
        .filter(|artifact| clients.is_empty() || clients.contains(&artifact.format.client))
        .map(|artifact| {
            let found = telltale_discover::discovery::discover_project_local_files(
                projects,
                artifact.project_relative_path,
                artifact.extension,
                MAX_PROJECT_ARTIFACTS,
            );
            RetiredProjectArtifacts {
                format: artifact.format,
                paths: found.paths,
                truncated: found.truncated,
                incomplete: found.incomplete,
            }
        })
        .collect()
}

/// The retired format with this code.
pub fn retired_source_format(code: &str) -> Option<&'static RetiredSourceFormat> {
    RETIRED_SOURCE_FORMATS
        .iter()
        .find(|format| format.code == code)
}

#[cfg(test)]
mod tests;
