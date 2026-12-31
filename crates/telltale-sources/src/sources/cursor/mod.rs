//! Cursor (experimental): the desktop app and the `cursor-agent` CLI. Its
//! tool table and the reader of the transcripts both write under
//! `<data>/projects/<workspace>/agent-transcripts/`.
//!
//! A transcript is a partial record. It has no tool results, times, call IDs,
//! models or working directories, so nothing here says whether a call ran, and
//! no process chain can be found. Cursor writes the whole file again when a
//! conversation goes on after a turn ended, and puts a note in the place of a
//! message over 5 MB. The chat databases it keeps beside are not read.
//!
//! `native` reads the lines. They are messages Pi's canonical mapper already
//! maps, so there is no second one (see `native`).

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod native;
pub(crate) mod tools;

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::CURSOR_AGENT_TRANSCRIPTS.source_id(),
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".cursor/projects",
    fixture_relative_path: "cursor/projects",
    // A workspace's directory also holds logs and settings.
    pattern: SourcePattern::ExtensionBelow {
        directories: &["*/agent-transcripts"],
        extension: "jsonl",
    },
    recursive: true,
    project_relative_path: None,
    // cursor-agent 2026.08.04-aaa8809 uses the value as it is.
    relocations: &[Relocation {
        variable: "CURSOR_DATA_DIR",
        relative_path: "projects",
        expands_home: false,
    }],
}];

#[cfg(test)]
mod tests;
