//! Codex source adapter: its source definitions and install signals.
//!
//! Native parsing lives in `native` and Canonical Observation v2 mapping in
//! `canonical`; both are crate-private and reached only through the
//! acquisition router. Shared reading belongs in `source_read`, not here.
//! Every source lies under the Codex home, whose location policy is
//! `telltale_discover::layout::codex`.

use crate::clients::{ClientSourceDef, SourcePattern};
use telltale_discover::layout::codex as layout;
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod canonical;
mod injected;
mod install;
pub(crate) mod native;
mod same_call;
mod script;
pub(crate) mod tools;

pub(crate) use install::{INSTALL, desktop_install_signals};

pub(crate) const SOURCES: &[ClientSourceDef] = &[
    ClientSourceDef {
        id: NativeSource::CODEX_SESSIONS.source_id(),
        kind: SourceKind::Jsonl,
        root: layout::ROOT,
        relative_path: "sessions",
        fixture_relative_path: "codex/sessions",
        pattern: SourcePattern::Extension("jsonl"),
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    },
    ClientSourceDef {
        id: NativeSource::CODEX_ARCHIVED_SESSIONS.source_id(),
        kind: SourceKind::ArchivedJsonl,
        root: layout::ROOT,
        relative_path: "archived_sessions",
        fixture_relative_path: "codex/archived_sessions",
        pattern: SourcePattern::Extension("jsonl"),
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    },
    ClientSourceDef {
        id: NativeSource::CODEX_HEADLESS_SESSIONS.source_id(),
        kind: SourceKind::HeadlessJsonl,
        root: layout::ROOT,
        relative_path: "headless",
        fixture_relative_path: "codex/headless",
        pattern: SourcePattern::Extension("jsonl"),
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    },
];

#[cfg(test)]
mod tests;
