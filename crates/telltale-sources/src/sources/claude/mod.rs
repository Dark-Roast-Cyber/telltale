//! Claude Code source adapter: its source definitions and install signals.
//!
//! Native parsing lives in `native` and Canonical Observation v2 mapping in
//! `canonical`; both are crate-private and reached only through the
//! acquisition router. Shared reading belongs in `source_read`, not here.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod canonical;
mod injected;
mod install;
pub(crate) mod native;
pub(crate) mod tools;

pub(crate) use install::{INSTALL, desktop_install_signals};

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::CLAUDE_PROJECTS.source_id(),
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".claude/projects",
    fixture_relative_path: "claude/projects",
    pattern: SourcePattern::Extension("jsonl"),
    recursive: true,
    project_relative_path: None,
    // CLAUDE_CONFIG_DIR moves everything Claude Code writes, including
    // projects/ (anthropics/claude-code CHANGELOG.md#L4631 at 9fa26078;
    // code.claude.com/docs/en/env-vars). No home expansion is documented.
    relocations: &[Relocation {
        variable: "CLAUDE_CONFIG_DIR",
        relative_path: "projects",
        expands_home: false,
    }],
}];

#[cfg(test)]
mod tests;
