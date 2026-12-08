//! Pi coding agent source adapter: its source definitions and install signals.
//!
//! Pi (`earendil-works/pi`) writes one append-only JSONL file per session
//! under `~/.pi/agent/sessions/<cwd slug>/<timestamp>_<session id>.jsonl`: a
//! `session` header, then entries that form a tree through `id`/`parentId`.
//! Native parsing lives in `native` and Canonical Observation v2 mapping in
//! `canonical`; both are crate-private and reached only through the
//! acquisition router. Shared reading belongs in `source_read`, not here.
//!
//! `PI_CODING_AGENT_SESSION_DIR` (files directly in that directory) and
//! `PI_CODING_AGENT_DIR` (`<dir>/sessions/<cwd slug>/`) relocate the store;
//! environment-resolved discovery searches both. A `sessionDir` setting in
//! `settings.json` or a `--session-dir` flag is not read.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod canonical;
mod install;
pub(crate) mod native;
pub(crate) mod tools;

pub(crate) use install::{INSTALL, managed_install_signals};

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::PI_SESSIONS.source_id(),
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".pi/agent/sessions",
    fixture_relative_path: "pi/sessions",
    pattern: SourcePattern::Extension("jsonl"),
    recursive: true,
    project_relative_path: None,
    // earendil-works/pi v1.5.2 (b4afdddf), unchanged at v1.7.0:
    // packages/coding-agent/src/main.ts#L739-L743 reads the session directory
    // from PI_CODING_AGENT_SESSION_DIR, and src/config.ts#L630-L636 and
    // #L674-L676 put sessions/ under PI_CODING_AGENT_DIR. Both expand `~`
    // (src/utils/paths.ts#L132-L138; `~\` on Windows only).
    relocations: &[
        Relocation {
            variable: "PI_CODING_AGENT_SESSION_DIR",
            relative_path: "",
            expands_home: true,
        },
        Relocation {
            variable: "PI_CODING_AGENT_DIR",
            relative_path: "sessions",
            expands_home: true,
        },
    ],
}];

#[cfg(test)]
mod tests;
