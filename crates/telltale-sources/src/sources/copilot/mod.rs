//! GitHub Copilot source adapter: its source definitions and install signals.
//!
//! `session_events` maps the CLI's session-state event stream, the one Copilot
//! store Telltale reads. The historical project-local process log
//! (`copilot.process_log`) is no longer read and its identity is unsupported;
//! its files under project roots are only recognized by name as the retired
//! format [`RETIRED_PROCESS_LOG`]. The reader is crate-private and reached
//! through the acquisition router.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use crate::retired::{ProjectArtifact, RetiredSourceFormat};
use telltale_schema::clients::{ClientId, NativeSource, SourceKind};

mod install;
pub(crate) mod session_events;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SESSION_EVENTS_ID: &str = NativeSource::COPILOT_SESSION_EVENTS.source_id();

/// The project-local process log older Copilot CLI releases wrote. It is an
/// artifact, not a session store: current sessions are read from
/// `session-state` whether or not one exists.
pub(crate) const RETIRED_PROCESS_LOG: RetiredSourceFormat = RetiredSourceFormat {
    client: ClientId::Copilot,
    code: "copilot_process_log",
    summary: "older process log artifact (logs/copilot), not read; current sessions are read from session-state",
};

/// `logs/copilot/*.log` below a project root, matched by name only.
pub(crate) const RETIRED_PROCESS_LOG_FILES: ProjectArtifact = ProjectArtifact {
    format: &RETIRED_PROCESS_LOG,
    project_relative_path: "logs/copilot",
    extension: "log",
};

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: SESSION_EVENTS_ID,
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".copilot/session-state",
    fixture_relative_path: "copilot/session-state",
    pattern: SourcePattern::NestedFile("events.jsonl"),
    recursive: true,
    project_relative_path: None,
    relocations: &[Relocation {
        variable: "COPILOT_HOME",
        relative_path: "session-state",
        expands_home: false,
    }],
}];
