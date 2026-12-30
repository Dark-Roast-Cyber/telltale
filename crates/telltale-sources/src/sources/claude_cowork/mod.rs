//! Claude Cowork source definition (experimental, read only on opt-in).
//!
//! The Claude desktop app runs Claude Code for each Cowork session with a
//! configuration directory of its own, so a session's transcript is a Claude
//! Code project file and the Claude reader reads it, under this identity.

use crate::clients::{ClientSourceDef, PathRoot, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::CLAUDE_COWORK_PROJECTS.source_id(),
    kind: SourceKind::Jsonl,
    // The macOS location. The app keeps its data elsewhere on Windows.
    root: PathRoot::DataHome,
    relative_path: "Claude/local-agent-mode-sessions",
    fixture_relative_path: "claude_cowork/local-agent-mode-sessions",
    // `audit.jsonl` beside a transcript repeats its messages.
    pattern: SourcePattern::FileNameContainsExcept {
        contains: ".jsonl",
        excluded_suffix: "audit.jsonl",
        excluded_hex32_after: &[],
    },
    recursive: true,
    project_relative_path: None,
    relocations: &[],
}];
