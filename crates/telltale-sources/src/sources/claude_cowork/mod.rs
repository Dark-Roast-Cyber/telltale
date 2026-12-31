//! Claude Cowork source definition (experimental, read only on opt-in).
//!
//! The Claude desktop app runs Claude Code for each Cowork session with a
//! configuration directory of its own, so a session's transcript should be a
//! Claude Code project file, and the Claude reader reads it under this identity.
//! That and the locations are read from the app (20.10192.1, macOS); no real
//! Cowork transcript has been read.

pub(crate) mod tools;

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

const STORE: &str = "Claude/local-agent-mode-sessions";

const fn windows(variable: &'static str, relative_path: &'static str) -> Relocation {
    Relocation {
        variable,
        relative_path,
        expands_home: false,
    }
}

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::CLAUDE_COWORK_PROJECTS.source_id(),
    kind: SourceKind::Jsonl,
    // The macOS location.
    root: PathRoot::DataHome,
    relative_path: STORE,
    fixture_relative_path: "claude_cowork/local-agent-mode-sessions",
    // `<account>/<organization>/[agent/]<session>/`. The rest of a session holds
    // the user's files, which can have a `.claude/projects` of their own, and
    // `audit.jsonl`, which repeats the messages.
    pattern: SourcePattern::ExtensionBelow {
        directories: &["*/*/*/.claude/projects", "*/*/agent/*/.claude/projects"],
        extension: "jsonl",
    },
    recursive: true,
    project_relative_path: None,
    // On Windows the app moved its data out of its package.
    relocations: &[
        windows("APPDATA", STORE),
        windows(
            "LOCALAPPDATA",
            "Claude-Data/claude_pzs8sxrjxfjjc/local-agent-mode-sessions",
        ),
        windows("LOCALAPPDATA", "Claude-Data/local-agent-mode-sessions"),
        windows(
            "LOCALAPPDATA",
            "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude/local-agent-mode-sessions",
        ),
    ],
}];

#[cfg(test)]
mod tests;
