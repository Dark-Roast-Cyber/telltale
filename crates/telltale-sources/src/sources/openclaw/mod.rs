//! OpenClaw source adapter: its source definitions and install signals.
//!
//! Native parsing lives in `native` and Canonical Observation v2 mapping in
//! `canonical`; both are crate-private and reached only through the
//! acquisition router. Shared reading belongs in `source_read`, not here.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::SourceKind;

pub(crate) mod canonical;
mod install;
pub(crate) mod native;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: "openclaw.agents",
    kind: SourceKind::Jsonl,
    root: PathRoot::Home,
    relative_path: ".openclaw/agents",
    fixture_relative_path: "openclaw/agents",
    pattern: SourcePattern::FileNameContains(".jsonl"),
    recursive: true,
    project_relative_path: None,
    relocations: RELOCATIONS,
}];

/// openclaw/openclaw v2026.10.2 (b8952d47): the state directory is
/// OPENCLAW_STATE_DIR, else `<home>/.openclaw`, where OPENCLAW_HOME replaces the
/// OS home (src/config/state-dir.ts#L21-L44,
/// packages/normalization-core/src/home-dir.ts#L45-L62). Both expand `~`
/// (src/infra/home-dir.ts#L79-L102). Agent stores lie under `agents/`
/// (src/agents/agent-scope-config.ts#L585-L587). Named profiles
/// (`~/.openclaw-<profile>`) and a per-agent `agentDir` setting are not read.
const RELOCATIONS: &[Relocation] = &[
    Relocation {
        variable: "OPENCLAW_STATE_DIR",
        relative_path: "agents",
        expands_home: true,
    },
    Relocation {
        variable: "OPENCLAW_HOME",
        relative_path: ".openclaw/agents",
        expands_home: true,
    },
];

#[cfg(test)]
mod tests;
