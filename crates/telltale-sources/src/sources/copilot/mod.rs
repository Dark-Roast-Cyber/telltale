//! GitHub Copilot source adapter: its source definitions and install signals.
//!
//! `session_events` maps the CLI's session-state event stream, the one Copilot
//! store Telltale reads. The historical project-local process log
//! (`copilot.process_log`) is no longer discovered or read; its identity is
//! unsupported. The reader is crate-private and reached through the
//! acquisition router.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

mod install;
pub(crate) mod session_events;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SESSION_EVENTS_ID: &str = NativeSource::COPILOT_SESSION_EVENTS.source_id();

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
