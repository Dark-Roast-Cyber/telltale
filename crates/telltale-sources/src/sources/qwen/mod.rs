//! Qwen CLI source adapter: its source definitions and install signals.
//!
//! Its lines are envelope records: `sources::envelope` reads and maps them,
//! and `native` declares what Qwen does differently. All are crate-private and
//! reached only through the acquisition router. Shared reading belongs in
//! `source_read`, not here.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

mod install;
pub(crate) mod native;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::QWEN_PROJECTS.source_id(),
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".qwen/projects",
    fixture_relative_path: "qwen/projects",
    pattern: SourcePattern::Extension("jsonl"),
    recursive: true,
    project_relative_path: None,
    // QwenLM/qwen-code v0.25.1 (c1a8218f) packages/core/src/config/storage.ts:
    // projects/ lies under the runtime base directory, QWEN_RUNTIME_DIR, else
    // QWEN_HOME, else ~/.qwen (#L172-L203, #L619-L623); both expand `~`
    // (#L71-L91). A runtimeOutputDir setting is not read.
    relocations: &[
        Relocation {
            variable: "QWEN_RUNTIME_DIR",
            relative_path: "projects",
            expands_home: true,
        },
        Relocation {
            variable: "QWEN_HOME",
            relative_path: "projects",
            expands_home: true,
        },
    ],
}];

#[cfg(test)]
mod tests;
