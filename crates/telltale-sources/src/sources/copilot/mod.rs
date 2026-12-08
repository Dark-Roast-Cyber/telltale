//! GitHub Copilot source adapter: its source definitions and install signals.
//!
//! `session_events` maps the CLI's current session-state event stream.
//! `native` and `canonical` handle the historical project-local process log.
//! Both readers are crate-private and reached through the acquisition router.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod canonical;
mod install;
pub(crate) mod native;
pub(crate) mod session_events;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SESSION_EVENTS_ID: &str = NativeSource::COPILOT_SESSION_EVENTS.source_id();

pub(crate) const SOURCES: &[ClientSourceDef] = &[
    ClientSourceDef {
        id: NativeSource::COPILOT_PROCESS_LOG.source_id(),
        kind: SourceKind::CopilotProcessLog,
        root: PathRoot::ProjectLocal,
        relative_path: "logs/copilot",
        fixture_relative_path: "copilot",
        pattern: SourcePattern::Extension("log"),
        recursive: false,
        project_relative_path: Some("logs/copilot"),
        relocations: &[],
    },
    ClientSourceDef {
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
    },
];
